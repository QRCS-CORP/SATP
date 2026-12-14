/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

/*! \file server.c
 * \brief Native SATP server listener and worker implementation.
 */

#include "server.h"
#include "connections.h"
#include "kex.h"
#include "satpcredential.h"
#include "acp.h"
#include "async.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "scb.h"
#include "sha3.h"
#include "stringutils.h"
#include "timestamp.h"

/*! \def SERVER_AUTHENTICATION_REQUEST_MESSAGE_SIZE
 * \brief Fixed encoded body size for the request.
 */
#define SERVER_AUTHENTICATION_REQUEST_MESSAGE_SIZE (SATP_DID_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE)
/*! \def SERVER_AUTHENTICATION_REQUEST_PACKET_SIZE
 * \brief Fixed encoded packet size for the request.
 */
#define SERVER_AUTHENTICATION_REQUEST_PACKET_SIZE (SATP_HEADER_SIZE + SERVER_AUTHENTICATION_REQUEST_MESSAGE_SIZE)
/*! \def SERVER_AUTHENTICATION_RESPONSE_MESSAGE_SIZE
 * \brief Fixed encoded body size for the response.
 */
#define SERVER_AUTHENTICATION_RESPONSE_MESSAGE_SIZE (SATP_SID_SIZE + SATP_MACTAG_SIZE)
/*! \def SERVER_AUTHENTICATION_RESPONSE_PACKET_SIZE
 * \brief Fixed encoded packet size for the response.
 */
#define SERVER_AUTHENTICATION_RESPONSE_PACKET_SIZE (SATP_HEADER_SIZE + SERVER_AUTHENTICATION_RESPONSE_MESSAGE_SIZE)

/** \cond */
/*! \struct server_receiver_state
 * \brief Server worker context and borrowed integration callbacks.
 */
typedef struct server_receiver_state
{
	uint8_t sid[SATP_SID_SIZE]; /*!< Local server identity. */
	satp_connection_state* pcns; /*!< Borrowed pool slot owned by the worker until release. */
	const satp_server_key* skey; /*!< Borrowed server credential until copied for exchange. */
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t); /*!< Receives borrowed authenticated bytes during invocation. */
	void (*disconnect_callback)(satp_connection_state*); /*!< Receives borrowed connection during notification. */
	bool (*authentication_callback)(satp_connection_state*, const uint8_t*, size_t); /*!< Returns true to admit the protected application session. */
} server_receiver_state; /*!< Server worker context type. */
/** \endcond */

/** \cond */

/*! \brief Shared pause control; access through QSC atomic operations. */
volatile bool m_server_pause = false;
/*! \brief Shared run control; access through QSC atomic operations. */
volatile bool m_server_run = false;
/*! \brief Process-wide native listener ownership, held through final worker cleanup. */
static volatile bool m_server_owned = false;

/*!
 * \brief Load temporary branch key material for the exchange.
 * \param pkss Writable server exchange state.
 * \param prcv Borrowed receiver state containing the server credential.
 */
static void server_state_initialize(satp_kex_server_state* pkss, server_receiver_state* prcv)
{
	/* copy the server key */
	qsc_memutils_copy(pkss->sdk, prcv->skey->sdk, SATP_SKEY_SIZE);
	qsc_memutils_copy(pkss->sid, prcv->skey->sid, SATP_SID_SIZE);
	qsc_memutils_copy(pkss->stc, prcv->skey->stc, SATP_SKEY_SIZE);
	pkss->expiration = prcv->skey->expiration;
	/* hook up the callback and reset the server key pointer */
	prcv->skey = NULL;
}

/*!
 * \brief Send the protected application authentication confirmation.
 * \param prcv Borrowed receiver state and its exclusive transmit state.
 * \return True if the complete response was encrypted and sent.
 */
static bool server_authentication_response(server_receiver_state* prcv)
{
	satp_network_packet pkt = { 0U };
	uint8_t sbuf[SERVER_AUTHENTICATION_RESPONSE_PACKET_SIZE] = { 0U };
	uint8_t smsg[SERVER_AUTHENTICATION_RESPONSE_PACKET_SIZE] = { 0U };
	size_t mlen;

	mlen = 0;

	/* encrypt the packet */
	pkt.pmessage = sbuf + SATP_HEADER_SIZE;
	if (satp_encrypt_packet(prcv->pcns, prcv->sid, SATP_SID_SIZE, &pkt) != satp_error_none)
	{
		return false;
	}


	/* serialize and send to the client */
	if (satp_packet_to_stream_checked(&pkt, smsg, sizeof(smsg), &mlen) == true &&
		mlen == SERVER_AUTHENTICATION_RESPONSE_PACKET_SIZE)
	{
		return (qsc_socket_send_all(&prcv->pcns->target, smsg, mlen, qsc_socket_send_flag_none) == mlen);
	}

	return false;
}

/*!
 * \brief Run the server connection worker through authentication and message reception.
 * \param prcv Worker-owned receiver allocation; freed on exit after returning the connection slot.
 * \note Callbacks borrow connection state and data only for invocation.
 */
static void server_receive_loop(void* prcv)
{
	SATP_ASSERT(prcv != NULL);

	satp_network_packet pkt = { 0U };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0U };
	server_receiver_state* pprcv;
	satp_kex_server_state* pkss;
	uint32_t cid;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t slen;
	satp_errors err;
	uint8_t did[SATP_DID_SIZE] = { 0U };
	bool auth;

	auth = false;
	pprcv = (server_receiver_state*)prcv;
	cid = pprcv->pcns->cid;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));
	pkss = (satp_kex_server_state*)qsc_memutils_malloc(sizeof(satp_kex_server_state));

	if (pkss != NULL)
	{
		/* initialze the key state and run the key exchange */
		server_state_initialize(pkss, prcv);
		err = satp_kex_server_key_exchange_bound(pkss, pprcv->pcns, did);

		/* release the kex state */
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (err == satp_error_none)
		{
			rbuf = (uint8_t*)qsc_memutils_malloc(SATP_HEADER_SIZE);

			if (rbuf != NULL)
			{
				while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
				{
					mlen = 0U;
					slen = 0U;

					plen = qsc_socket_receive_all(&pprcv->pcns->target, rbuf, SATP_HEADER_SIZE, qsc_socket_receive_flag_none);

					if (plen == SATP_HEADER_SIZE)
					{
						satp_packet_header_deserialize(rbuf, &pkt);

						if (pkt.msglen > SATP_MACTAG_SIZE && pkt.msglen <= SATP_MESSAGE_MAX)
						{
							uint8_t* rtmp;

							plen = pkt.msglen + SATP_HEADER_SIZE;
							rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

							if (rtmp != NULL)
							{
								rbuf = rtmp;
								/* Complete the body of the header already received. */
								mlen = qsc_socket_receive_all(&pprcv->pcns->target, rbuf + SATP_HEADER_SIZE, pkt.msglen, qsc_socket_receive_flag_none);

								if (mlen == pkt.msglen)
								{
									pkt.pmessage = rbuf + SATP_HEADER_SIZE;

									if (pkt.flag == satp_flag_encrypted_message)
									{
										uint8_t* mstr;

										slen = pkt.msglen - SATP_MACTAG_SIZE;
										mstr = (uint8_t*)qsc_memutils_malloc(slen);

										if (mstr != NULL)
										{
											qsc_memutils_clear(mstr, slen);

											err = satp_decrypt_packet(pprcv->pcns, &pkt, mstr, &mlen);

											if (err == satp_error_none)
											{
												if (auth == true)
												{
													pprcv->receive_callback(pprcv->pcns, mstr, mlen);
												}
												else
												{
													if (mlen == SATP_DID_SIZE + SATP_HASH_SIZE && qsc_memutils_are_equal(did, mstr, SATP_DID_SIZE) == true &&
														pprcv->authentication_callback(pprcv->pcns, mstr, mlen) == true)
													{
														/* authentication challenge succeeded, the client is authenticated */
														if (server_authentication_response(pprcv) == true)
														{
															auth = true;
														}
														else
														{
															/* response send failed, set the error and disconnect */
															qsc_memutils_secure_erase(mstr, slen);
															qsc_memutils_alloc_free(mstr);
															satp_log_system_error(satp_error_authentication_failure);
															break;
														}
													}
													else
													{
														/* callback authentication failed, set the error and disconnect */
														qsc_memutils_secure_erase(mstr, slen);
														qsc_memutils_alloc_free(mstr);
														satp_log_system_error(satp_error_authentication_failure);
														break;
													}
												}
											}
											else
											{
												/* close the connection on authentication failure */
												qsc_memutils_secure_erase(mstr, slen);
												qsc_memutils_alloc_free(mstr);
												satp_log_system_error(satp_error_decryption_failure);
												break;
											}

											qsc_memutils_secure_erase(mstr, slen);
											qsc_memutils_alloc_free(mstr);
										}
										else
										{
											/* close the connection on memory allocation failure */
											satp_log_system_error(satp_error_allocation_failure);
											break;
										}
									}
									else if (pkt.flag == satp_flag_error_condition)
									{
										/* anti-dos: break on error message is conditional
										   on succesful authentication/decryption */
										if (satp_decrypt_error_message(&err, pprcv->pcns, rbuf) == true)
										{
											satp_log_system_error(err);
											break;
										}
									}
									else
									{
										/* unknown message type, breal out of caution */
										satp_log_system_error(satp_error_receive_failure);
										break;
									}
								}
								else
								{
									/* Incomplete TCP frames cannot be authenticated. */
									satp_log_system_error(satp_error_receive_failure);
									break;
								}
							}
						}
						else
						{
							/* message size exceeds maximum allowable */
							satp_log_write(satp_messages_invalid_request, cadd);
							break;
						}
					}
					else
					{
						satp_log_system_error(satp_error_receive_failure);
						break;
					}
				}

				qsc_memutils_alloc_free(rbuf);
			}
			else
			{
				/* close the connection on memory allocation failure */
				satp_log_system_error(satp_error_allocation_failure);
			}

			if (pprcv->disconnect_callback != NULL)
			{
				pprcv->disconnect_callback(pprcv->pcns);
			}
		}
		else
		{
			satp_log_system_error(satp_error_kex_auth_failure);
		}

	}
	else
	{
		satp_log_system_error(satp_error_allocation_failure);
	}

	/* The receiver alone owns final release; KEX may have cleared its mutable CID. */
	satp_connections_close_reset(cid);
	qsc_memutils_alloc_free(pprcv);
}

/*! \brief Accepts SATP clients and transfers each accepted socket to a receiver worker.
 * \param skey: [const satp_server_key*] Server key valid for the entire run.
 * \param source: [const qsc_socket*] Bound listening socket retained by caller.
 * \param receive_callback: Application plaintext receiver callback.
 * \param disconnect_callback: Optional disconnect callback before slot release.
 * \param authentication_callback: Application admission callback; invoked only with the native fixed-width authentication record and matching identity.
 * \return SATP error status, including allocation and accept failures.
 * \note The listening thread drains workers before disposing of the pool.
 */
static satp_errors server_start(const satp_server_key* skey,
	const qsc_socket* source,
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(satp_connection_state*),
	bool (*authentication_callback)(satp_connection_state*, const uint8_t*, size_t))
{
	SATP_ASSERT(skey != NULL);
	SATP_ASSERT(source != NULL);
	SATP_ASSERT(receive_callback != NULL);

	qsc_socket_exceptions res;
	satp_errors err;
	qsc_thread* workers;
	size_t clen;
	struct timeval timeout;

	err = satp_error_none;
	timeout.tv_sec = SATP_SERVER_PAUSE_INTERVAL / 1000U;
	timeout.tv_usec = (SATP_SERVER_PAUSE_INTERVAL % 1000U) * 1000U;

	if (satp_connections_initialize(SATP_CONNECTIONS_MAX) == true)
	{
		clen = satp_connections_size();
		workers = qsc_memutils_malloc(clen * sizeof(qsc_thread));

		if (workers == NULL)
		{
			satp_connections_dispose();
			return satp_error_allocation_failure;
		}

		qsc_memutils_clear(workers, clen * sizeof(qsc_thread));

		while (qsc_async_atomic_bool_load(&m_server_run) == true)
		{
			qsc_socket target = { 0U };
			satp_connection_state* cns;

			if (qsc_async_atomic_bool_load(&m_server_pause) == true)
			{
				qsc_async_thread_sleep(SATP_SERVER_PAUSE_INTERVAL);
				continue;
			}

			if (qsc_socket_receive_ready(source, &timeout) == false || qsc_async_atomic_bool_load(&m_server_run) == false ||
				qsc_async_atomic_bool_load(&m_server_pause) == true)
			{
				continue;
			}

			/* The listener owns socket subsystem initialization. */
			target.connection = QSC_UNINITIALIZED_SOCKET;
			res = qsc_socket_accept(source, &target);

			if (res == qsc_socket_exception_success)
			{
				cns = satp_connections_next();

				if (cns != NULL)
				{
					server_receiver_state* prcv;
					uint32_t cid;

					cid = cns->cid;

					/* Reap the prior worker before reusing its handle entry. */
					if (workers[cid] != (qsc_thread)0)
					{
						qsc_async_thread_wait(workers[cid]);
						workers[cid] = (qsc_thread)0;
					}

					cns->target = target;
					cns->target.connection_status = qsc_socket_state_connected;
					prcv = (server_receiver_state*)qsc_memutils_malloc(sizeof(server_receiver_state));

					if (prcv != NULL)
					{
						qsc_thread trcv;

						prcv->pcns = cns;
						prcv->disconnect_callback = disconnect_callback;
						prcv->receive_callback = receive_callback;
						prcv->authentication_callback = authentication_callback;
						qsc_memutils_copy(prcv->sid, skey->sid, SATP_SID_SIZE);
						prcv->skey = skey;

						trcv = qsc_async_thread_create(&server_receive_loop, prcv);
						workers[cid] = trcv;

						if (trcv == (qsc_thread)0)
						{
							(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
							satp_connections_close_reset(cns->cid);
							qsc_memutils_alloc_free(prcv);
							err = satp_error_allocation_failure;
						}
					}
					else
					{
						(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
						satp_connections_close_reset(cns->cid);
						err = satp_error_allocation_failure;
					}
				}
				else
				{
					(void)qsc_socket_shut_down(&target, qsc_socket_shut_down_flag_both);
					(void)qsc_socket_close_socket(&target);
					err = satp_error_hosts_exceeded;
				}
			}
			else if (qsc_async_atomic_bool_load(&m_server_run) == true)
			{
				err = satp_error_accept_fail;
			}
		}

		/* Shutdown only signals workers; the workers close and return their slots. */
		satp_connections_shutdown_active();
		qsc_async_thread_wait_all(workers, clen);
		qsc_memutils_alloc_free(workers);
		satp_connections_dispose();
	}
	else
	{
		err = satp_error_allocation_failure;
	}

	return err;
}
/** \endcond */

/* Public Functions */

/*! \brief Generate printable passphrase bytes from the QSC entropy provider.
 * \param passphrase Writable length-byte buffer, without a terminator requirement.
 * \param length Requested nonzero length.
 * \return True on success; false on invalid input or entropy failure, with output erased.
 */
bool satp_server_passphrase_generate_checked(char* passphrase, size_t length)
{
	uint8_t trnd[128U] = { 0U };
	size_t clen;
	bool res;

	clen = 0U;
	res = (passphrase != NULL && length != 0U);

	while (res == true && clen < length)
	{
		res = qsc_acp_generate(trnd, sizeof(trnd));

		if (res == true)
		{
			for (size_t i = 0U; i < sizeof(trnd) && clen < length; ++i)
			{
				if (trnd[i] > 32U && trnd[i] < 127U)
				{
					passphrase[clen] = (char)trnd[i];
					++clen;
				}
			}
		}
	}

	qsc_memutils_secure_erase(trnd, sizeof(trnd));

	if (res == false && passphrase != NULL)
	{
		qsc_memutils_secure_erase(passphrase, length);
	}

	return res;
}

/*! \brief Generate printable passphrase bytes using the legacy void interface.
 * \param passphrase Writable length-byte output; erased on failure, not terminated.
 * \param length Requested nonzero length.
 */
void satp_server_passphrase_generate(char* passphrase, size_t length)
{
	(void)satp_server_passphrase_generate_checked(passphrase, length);
}

/*! \brief Derive an SCB verifier using an accepted SCB seed representation.
 * \param phash Writable SATP_HASH_SIZE-byte verifier buffer, may exactly alias passphrase.
 * \param passphrase Readable passlen-byte input.
 * \param passlen Must equal a QSC SCB seed size (32 or 64 bytes); native authentication uses 32.
 * \return True on successful derivation; false on failure, with output erased.
 */
bool satp_server_passphrase_hash_generate_checked(uint8_t* phash, const char* passphrase, size_t passlen)
{
	qsc_scb_state sscb = { 0U };
	bool res;

	res = false;

	if (phash != NULL && passphrase != NULL && (passlen == QSC_SCB_256_SEED_SIZE || passlen == QSC_SCB_512_SEED_SIZE))
	{
		qsc_scb_initialize(&sscb, (const uint8_t*)passphrase, passlen, NULL, 0U, SATP_SCB_CPU_COST, SATP_SCB_MEMORY_COST);
		res = qsc_scb_generate(&sscb, phash, SATP_HASH_SIZE);
		qsc_scb_dispose(&sscb);
	}

	if (res == false && phash != NULL)
	{
		qsc_memutils_secure_erase(phash, SATP_HASH_SIZE);
	}

	return res;
}

/*! \brief Generate a verifier using the legacy void interface.
 * \param phash Writable SATP_HASH_SIZE-byte verifier; erased on failure.
 * \param passphrase Readable passlen-byte passphrase; may exactly alias phash.
 * \param passlen Must equal a QSC SCB seed size (32 or 64 bytes); native authentication uses 32.
 */
void satp_server_passphrase_hash_generate(uint8_t* phash, const char* passphrase, size_t passlen)
{
	(void)satp_server_passphrase_hash_generate_checked(phash, passphrase, passlen);
}

/*! \brief Verify an accepted passphrase against the stored SCB verifier.
 * \param phash Readable SATP_HASH_SIZE-byte stored verifier.
 * \param passphrase Readable passlen-byte passphrase.
 * \param passlen Must equal a QSC SCB seed size (32 or 64 bytes); native authentication uses 32.
 * \return True only when derivation succeeds and the verifier matches.
 */
bool satp_server_passphrase_hash_verify(const uint8_t* phash, const char* passphrase, size_t passlen)
{
	uint8_t tmph[SATP_HASH_SIZE] = { 0U };
	bool res;

	res = false;

	if (phash != NULL && satp_server_passphrase_hash_generate_checked(tmph, passphrase, passlen) == true)
	{
		res = (qsc_intutils_verify(tmph, phash, SATP_HASH_SIZE) == 0);
	}

	qsc_memutils_secure_erase(tmph, sizeof(tmph));

	return res;
}

/*!
 * \brief Pause the server.
 *
 * \details
 * This function temporarily suspends the acceptance of new client connections. While paused, the server continues
 * to service existing connections but does not allow any new joins until it is resumed.
 */
void satp_server_pause(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, true);
}

/*!
 * \brief Quit the server.
 *
 * \details
 * Requests termination of the active listener. The listener signals sockets, joins workers and releases resources before its blocking start call returns. This function does not wait for callbacks or free resources.
 */
void satp_server_quit(void)
{
	qsc_async_atomic_bool_store(&m_server_run, false);
	qsc_async_atomic_bool_store(&m_server_pause, false);
}

/*!
 * \brief Resume the server listener.
 *
 * \details
 * This function resumes the server's listener functionality after it has been paused. Once resumed, the server will
 * once again accept new incoming client connections.
 */
void satp_server_resume(void)
{
	qsc_async_atomic_bool_store(&m_server_pause, false);
}

/*!
 * \brief Start the IPv4 multi-threaded server.
 *
 * \details
 * This function initializes and starts the SATP server for IPv4 connections using a multi-threaded architecture.
 * It listens on the provided socket and uses the specified SATP private key for secure key exchange and authentication.
 * Three callback functions are provided:
 * - A receive callback to process incoming client data streams.
 * - A disconnect callback to notify the application when a client disconnects.
 * - An authentication callback to decide whether the protected session is admitted.
 *
 * \param skey [const] Borrowed server derivation credential; keep valid until the blocking server call returns.
 * \param receive_callback Callback processing borrowed authenticated bytes and connection state during invocation.
 * \param disconnect_callback Optional callback receiving a borrowed connection during disconnect notification.
 * \param authentication_callback Required admission callback receiving borrowed connection and the validated fixed-width identity/passphrase record.
 *
 * \note Only one native listener may run per process. Callbacks must return cooperatively and must not close, dispose or retain borrowed connections.
 * \return SATP status; concurrent start returns satp_error_invalid_request.
 */
satp_errors satp_server_start_ipv4(const satp_server_key* skey,
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(satp_connection_state*),
	bool (*authentication_callback)(satp_connection_state*, const uint8_t*, size_t))
{
	SATP_ASSERT(skey != NULL);
	SATP_ASSERT(receive_callback != NULL);

	qsc_socket ssck = { 0U };
	qsc_ipinfo_ipv4_address addt = { 0U };
	qsc_socket_exceptions res;
	satp_errors err;

	if (skey == NULL || receive_callback == NULL || authentication_callback == NULL)
	{
		return satp_error_invalid_input;
	}

	if (satp_credential_expiration_valid(skey->expiration) == false)
	{
		return satp_error_key_expired;
	}

	if (qsc_async_atomic_bool_compare_exchange(&m_server_owned, false, true) == false)
	{
		return satp_error_invalid_request;
	}

	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);
	satp_logger_acquire();

	addt = qsc_ipinfo_ipv4_address_any();
	qsc_socket_server_initialize(&ssck);
	res = qsc_socket_create(&ssck, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

	if (res == qsc_socket_exception_success)
	{
		res = qsc_socket_bind_ipv4(&ssck, &addt, SATP_SERVER_PORT);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_listen(&ssck, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

			if (res == qsc_socket_exception_success)
			{
				err = server_start(skey, &ssck, receive_callback, disconnect_callback, authentication_callback);

				if (err != satp_error_none)
				{
					satp_log_system_error(err);
				}
			}
			else
			{
				satp_log_message(satp_messages_listener_fail);
				err = satp_error_listener_fail;
			}
		}
		else
		{
			satp_log_message(satp_messages_accept_fail);
			err = satp_error_connection_failure;
		}
	}
	else
	{
		satp_log_message(satp_messages_accept_fail);
		err = satp_error_connection_failure;
	}

	(void)qsc_socket_close_socket(&ssck);
	satp_logger_release();
	qsc_async_atomic_bool_store(&m_server_run, false);
	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_owned, false);

	return err;
}

/*!
 * \brief Start the IPv6 multi-threaded server.
 *
 * \details
 * This function initializes and starts the SATP server for IPv6 connections using a multi-threaded design.
 * It listens on the provided IPv6 socket and employs the specified SATP private key for secure communications.
 * The server uses receive, disconnect and application authentication callbacks.
 *
 * \param skey [const] Borrowed server derivation credential; keep valid until the blocking server call returns.
 * \param receive_callback Callback processing borrowed authenticated bytes and connection state during invocation.
 * \param disconnect_callback Optional callback receiving a borrowed connection during disconnect notification.
 * \param authentication_callback Required admission callback receiving borrowed connection and the validated fixed-width identity/passphrase record.
 *
 * \note Only one native listener may run per process. Callbacks must return cooperatively and must not close, dispose or retain borrowed connections.
 * \return SATP status; concurrent start returns satp_error_invalid_request.
 */
satp_errors satp_server_start_ipv6(const satp_server_key* skey,
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(satp_connection_state*),
	bool (*authentication_callback)(satp_connection_state*, const uint8_t*, size_t))
{
	SATP_ASSERT(skey != NULL);
	SATP_ASSERT(receive_callback != NULL);

	qsc_socket ssck = { 0U };
	qsc_ipinfo_ipv6_address addt = { 0U };
	qsc_socket_exceptions res;
	satp_errors err;

	if (skey == NULL || receive_callback == NULL || authentication_callback == NULL)
	{
		return satp_error_invalid_input;
	}

	if (satp_credential_expiration_valid(skey->expiration) == false)
	{
		return satp_error_key_expired;
	}

	if (qsc_async_atomic_bool_compare_exchange(&m_server_owned, false, true) == false)
	{
		return satp_error_invalid_request;
	}

	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_run, true);
	satp_logger_acquire();

	addt = qsc_ipinfo_ipv6_address_any();
	qsc_socket_server_initialize(&ssck);
	res = qsc_socket_create(&ssck, qsc_socket_address_family_ipv6, qsc_socket_transport_stream, qsc_socket_protocol_tcp);

	if (res == qsc_socket_exception_success)
	{
		res = qsc_socket_bind_ipv6(&ssck, &addt, SATP_SERVER_PORT);

		if (res == qsc_socket_exception_success)
		{
			res = qsc_socket_listen(&ssck, QSC_SOCKET_SERVER_LISTEN_BACKLOG);

			if (res == qsc_socket_exception_success)
			{
				err = server_start(skey, &ssck, receive_callback, disconnect_callback, authentication_callback);

				if (err != satp_error_none)
				{
					satp_log_system_error(err);
				}
			}
			else
			{
				satp_log_message(satp_messages_listener_fail);
				err = satp_error_listener_fail;
			}
		}
		else
		{
			satp_log_message(satp_messages_accept_fail);
			err = satp_error_connection_failure;
		}
	}
	else
	{
		satp_log_message(satp_messages_accept_fail);
		err = satp_error_connection_failure;
	}

	(void)qsc_socket_close_socket(&ssck);
	satp_logger_release();
	qsc_async_atomic_bool_store(&m_server_run, false);
	qsc_async_atomic_bool_store(&m_server_pause, false);
	qsc_async_atomic_bool_store(&m_server_owned, false);

	return err;
}
