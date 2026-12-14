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

/*! \file client.c
 * \brief Native SATP client connection and worker implementation.
 */

#include "client.h"
#include "kex.h"
#include "satpcredential.h"
#include "acp.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socket.h"
#include "socketclient.h"

/*! \def CLIENT_AUTHENTICATION_REQUEST_MESSAGE_SIZE
 * \brief Fixed encoded body size for the request.
 */
#define CLIENT_AUTHENTICATION_REQUEST_MESSAGE_SIZE (SATP_DID_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE)
/*! \def CLIENT_AUTHENTICATION_REQUEST_PACKET_SIZE
 * \brief Fixed encoded packet size for the request.
 */
#define CLIENT_AUTHENTICATION_REQUEST_PACKET_SIZE (SATP_HEADER_SIZE + CLIENT_AUTHENTICATION_REQUEST_MESSAGE_SIZE)
/*! \def CLIENT_AUTHENTICATION_RESPONSE_MESSAGE_SIZE
 * \brief Fixed encoded body size for the response.
 */
#define CLIENT_AUTHENTICATION_RESPONSE_MESSAGE_SIZE (SATP_SID_SIZE + SATP_MACTAG_SIZE)
/*! \def CLIENT_AUTHENTICATION_RESPONSE_PACKET_SIZE
 * \brief Fixed encoded packet size for the response.
 */
#define CLIENT_AUTHENTICATION_RESPONSE_PACKET_SIZE (SATP_HEADER_SIZE + CLIENT_AUTHENTICATION_RESPONSE_MESSAGE_SIZE)

/*! \struct client_receiver_state
 * \brief Client-owned receiver worker context.
 */
typedef struct client_receiver_state
{
	satp_connection_state* pcns; /*!< Owned connection, borrowed by the worker. */
	void (*callback)(satp_connection_state*, const uint8_t*, size_t); /*!< Borrowed callback; connection, bytes and length are valid during invocation only. */
} client_receiver_state; /*!< Client receiver context type. */

/*!
 * \brief Close and dispose the client connection.
 * \param prcv Owner of the connection; call only after the receiving worker has stopped.
 */
static void client_connection_dispose(client_receiver_state* prcv)
{
	/* The caller owns final socket closure after receiver completion. */
	satp_connection_close(prcv->pcns, satp_error_none, true);

	/* dispose of resources */
	satp_connection_dispose(prcv->pcns);
}

/*!
 * \brief Load the current device leaf into the temporary exchange state.
 * \param cls Writable client exchange state.
 * \param cns Writable connection state.
 * \param ckey Borrowed initialized device credential.
 * \return True if the current leaf is available.
 */
static bool client_initialize(satp_kex_client_state* cls, satp_connection_state* cns, satp_device_key* ckey)
{
	SATP_ASSERT(cls != NULL);
	SATP_ASSERT(ckey != NULL);

	const uint8_t* pkey;
	bool res;

	res = false;

	if (cls != NULL && cns != NULL && ckey != NULL && satp_credential_expiration_valid(ckey->expiration) == true)
	{
		/* get the current key index and key pointer */
		cls->kidx = qsc_intutils_be8to32(ckey->kid + SATP_DID_SIZE);

		if (cls->kidx < SATP_KEY_TREE_COUNT)
		{
			pkey = ckey->ktree + (cls->kidx * SATP_DKEY_SIZE);

			/* reject a key-tree leaf that has already been consumed */
			if (qsc_memutils_zeroed(pkey, SATP_DKEY_SIZE) == false)
			{
				/* copy the current key from the set */
				qsc_memutils_copy(cls->dk, pkey, SATP_DKEY_SIZE);
				/* copy kid and server secret */
				qsc_memutils_copy(cls->kid, ckey->kid, SATP_KID_SIZE);
				qsc_memutils_copy(cls->stc, ckey->stc, SATP_SKEY_SIZE);
				qsc_memutils_secure_erase(cls->hc, SATP_HASH_SIZE);

				cls->expiration = ckey->expiration;
				cns->rxseq = 0U;
				cns->txseq = 0U;
				cns->exflag = satp_flag_none;
				res = true;
			}
		}
	}

	return res;
}

/*!
 * \brief Receive authenticated messages and notify the client callback.
 * \param prcv Borrowed client receiver state valid until worker exit.
 * \note The worker must terminate before the caller destroys its state.
 */
static void client_receive_loop(void* prcv)
{
	SATP_ASSERT(prcv != NULL);

	satp_network_packet pkt = { 0U };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0U };
	client_receiver_state* pprcv;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t slen;
	satp_errors err;

	err = satp_error_general_failure;
	pprcv = (client_receiver_state*)prcv;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));

	rbuf = (uint8_t*)qsc_memutils_malloc(SATP_HEADER_SIZE);

	if (rbuf != NULL)
	{
		while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, SATP_HEADER_SIZE);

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
								uint8_t* rmsg;

								slen = pkt.msglen;
								slen -= SATP_MACTAG_SIZE;
								rmsg = (uint8_t*)qsc_memutils_malloc(slen);

								if (rmsg != NULL)
								{
									qsc_memutils_clear(rmsg, slen);
									err = satp_decrypt_packet(pprcv->pcns, &pkt, rmsg, &mlen);

									if (err == satp_error_none)
									{
										pprcv->callback(pprcv->pcns, rmsg, mlen);
									}
									else
									{
										/* close the connection on authentication failure */
										satp_log_system_error(err);
										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
										break;
									}

									qsc_memutils_secure_erase(rmsg, slen);
									qsc_memutils_alloc_free(rmsg);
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
								satp_log_system_error(satp_error_receive_failure);
								break;
							}
						}
						else
						{
							satp_log_system_error(satp_error_receive_failure);
							break;
						}
					}
					else
					{
						/* close the connection on memory allocation failure */
						satp_log_system_error(satp_error_allocation_failure);
						break;
					}
				}
				else
				{
					/* close the connection on invalid message length */
					satp_log_system_error(satp_error_invalid_input);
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
		satp_log_system_error(satp_error_allocation_failure);
	}
}

/*!
 * \brief Send protected application authentication and verify the response.
 * \param prcv Borrowed receiver state before the worker starts.
 * \param ckey Borrowed device credential including its passphrase representation.
 * \return True on successful application authentication.
 */
static bool client_authentication_request(const client_receiver_state* prcv, const satp_device_key* ckey)
{
	satp_network_packet pkt = { 0U };
	uint8_t pmsg[SATP_DID_SIZE + SATP_HASH_SIZE] = { 0U };
	uint8_t rbuf[CLIENT_AUTHENTICATION_RESPONSE_PACKET_SIZE] = { 0U };
	uint8_t sbuf[CLIENT_AUTHENTICATION_REQUEST_PACKET_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;

	if (prcv != NULL && prcv->pcns != NULL && ckey != NULL && ckey->spass != NULL)
	{
		/* Copy the device identity and fixed-size passphrase representation. */
		qsc_memutils_copy(pmsg, ckey->kid, SATP_DID_SIZE);
		qsc_memutils_copy(pmsg + SATP_DID_SIZE, ckey->spass, SATP_HASH_SIZE);

		/* encrypt the auth request */
		pkt.pmessage = sbuf + SATP_HEADER_SIZE;
		if (satp_encrypt_packet(prcv->pcns, pmsg, sizeof(pmsg), &pkt) == satp_error_none)
		{
			/* send to the server */
			satp_packet_header_serialize(&pkt, sbuf);
			if (qsc_socket_send_all(&prcv->pcns->target, sbuf, CLIENT_AUTHENTICATION_REQUEST_PACKET_SIZE, qsc_socket_send_flag_none) == CLIENT_AUTHENTICATION_REQUEST_PACKET_SIZE)
			{
				/* wait for the server response */
				mlen = qsc_socket_receive_all(&prcv->pcns->target, rbuf, sizeof(rbuf), qsc_socket_receive_flag_none);

				if (mlen == CLIENT_AUTHENTICATION_RESPONSE_PACKET_SIZE)
				{
					uint8_t tbuf[CLIENT_AUTHENTICATION_RESPONSE_PACKET_SIZE] = { 0U };

					/* decrypt the packet */
					mlen = SATP_SID_SIZE;
					satp_packet_header_deserialize(rbuf, &pkt);
					pkt.pmessage = rbuf + SATP_HEADER_SIZE;
					if (pkt.msglen == CLIENT_AUTHENTICATION_RESPONSE_MESSAGE_SIZE)
					{
						res = (satp_decrypt_packet(prcv->pcns, &pkt, tbuf, &mlen) == satp_error_none && mlen == SATP_SID_SIZE);
					}

					if (res == true)
					{
						/* the returned server id must match the sid prefix embedded in the device id */
						res = (qsc_intutils_verify(ckey->kid, tbuf, SATP_SID_SIZE) == 0U);
					}

					qsc_memutils_secure_erase(tbuf, sizeof(tbuf));
				}
			}
		}
	}

	qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
	return res;
}

/*!
 * \brief Send an error code to the remote host.
 *
 * \details
 * This function transmits an SATP error code over the specified socket, thereby informing the remote host
 * of an error condition encountered during communication.
 *
 * \param sock A pointer to the initialized socket structure.
 * \param error The SATP error code to be sent.
 */
void satp_client_send_error(const qsc_socket* sock, satp_errors error)
{
	SATP_ASSERT(sock != NULL);

	if (sock != NULL)
	{
		if (qsc_socket_is_connected(sock) == true)
		{
			satp_network_packet resp = { 0U };
			uint8_t spct[SATP_HEADER_SIZE + SATP_ERROR_SIZE] = { 0U };

			resp.flag = satp_error_general_failure;
			resp.msglen = sizeof(uint8_t);
			resp.sequence = SATP_SEQUENCE_TERMINATOR;
			satp_packet_header_serialize(&resp, spct);
			spct[SATP_HEADER_SIZE] = (uint8_t)error;
			qsc_socket_send_all(sock, spct, sizeof(spct), qsc_socket_send_flag_none);
		}
	}
}

/*!
 * \brief Establish an IPv4 connection and perform the SATP key exchange.
 *
 * \details
 * The blocking call establishes the channel and application authentication, runs the sender and receive worker,
 * and releases the connection before returning.
 *
 * \param ckey Borrowed initialized device credential, including a readable SATP_HASH_SIZE-byte passphrase (not a precomputed hash).
 * \param address A pointer to the server's IPv4 network address.
 * \param port The server's port number.
 * \param send_func Required sender callback; exclusively owns transmit operations during invocation. Return to request closure; do not close, dispose or retain the borrowed connection.
 * \param receive_callback Required receive callback; borrows authenticated data and connection for invocation only. Must not transmit, close, dispose or retain the connection.
 *
 * \return Returns a value of type \c satp_errors indicating the success or failure of the connection
 *         and key exchange process.
 */
satp_errors satp_client_connect_ipv4(satp_device_key* ckey,
	const qsc_ipinfo_ipv4_address* address, uint16_t port,
	void (*send_func)(satp_connection_state*),
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t))
{
	SATP_ASSERT(ckey != NULL);
	SATP_ASSERT(address != NULL);
	SATP_ASSERT(send_func != NULL);
	SATP_ASSERT(receive_callback != NULL);

	satp_kex_client_state* pcls;
	client_receiver_state* prcv;
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	satp_errors err;

	pcls = NULL;
	prcv = NULL;

	if (ckey != NULL && satp_credential_expiration_valid(ckey->expiration) == false)
	{
		return satp_error_key_expired;
	}

	satp_logger_acquire();

	if (ckey != NULL && ckey->spass != NULL && address != NULL && send_func != NULL && receive_callback != NULL && port != 0U)
	{
		prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));
		pcls = (satp_kex_client_state*)qsc_memutils_malloc(sizeof(satp_kex_client_state));

		if (prcv != NULL)
		{
			qsc_memutils_clear(prcv, sizeof(client_receiver_state));
		}

		if (pcls != NULL)
		{
			qsc_memutils_clear(pcls, sizeof(satp_kex_client_state));
		}

		if (prcv != NULL && pcls != NULL)
		{
			/* The embedded RCS state may require 64-byte alignment on AVX512. */
			prcv->pcns = (satp_connection_state*)qsc_memutils_aligned_alloc(QSC_SIMD_ALIGNMENT, sizeof(satp_connection_state));

			if (prcv->pcns != NULL)
			{
				qsc_memutils_clear(prcv->pcns, sizeof(satp_connection_state));
				prcv->callback = receive_callback;
				qsc_socket_client_initialize(&prcv->pcns->target);

				serr = qsc_socket_client_connect_ipv4(&prcv->pcns->target, address, port);

				if (serr == qsc_socket_exception_success)
				{
					/* initialize the client */
					err = satp_error_none;

					if (client_initialize(pcls, prcv->pcns, ckey) == true)
					{
						/* perform the key exchange */
						err = satp_kex_client_key_exchange(pcls, prcv->pcns);

						if (err == satp_error_none)
						{
							/* send the authentication request */
							if (client_authentication_request(prcv, ckey) == true)
							{
								/* Start the receiver before allowing the sender to use the connection. */
								trcv = qsc_async_thread_create(&client_receive_loop, prcv);

								if (trcv != 0)
								{
									send_func(prcv->pcns);
									(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
									qsc_async_thread_wait(trcv);
								}
								else
								{
									err = satp_error_allocation_failure;
									satp_log_message(satp_messages_allocate_fail);
								}
							}
							else
							{
								err = satp_error_authentication_failure;
							}

						}
					}
					else
					{
						satp_log_message(satp_messages_invalid_request);
						err = satp_error_invalid_input;
					}
				}
				else
				{
					satp_log_message(satp_messages_connection_fail);
					err = satp_error_connection_failure;
				}

				client_connection_dispose(prcv);
			}
			else
			{
				satp_log_message(satp_messages_allocate_fail);
				err = satp_error_allocation_failure;
			}
		}
		else
		{
			satp_log_message(satp_messages_allocate_fail);
			err = satp_error_allocation_failure;
		}
	}
	else
	{
		satp_log_message(satp_messages_invalid_request);
		err = satp_error_invalid_input;
	}

	satp_logger_release();

	if (pcls != NULL)
	{
		qsc_memutils_secure_erase(pcls, sizeof(satp_kex_client_state));
		qsc_memutils_alloc_free(pcls);
		pcls = NULL;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			qsc_memutils_secure_erase(prcv->pcns, sizeof(satp_connection_state));
			qsc_memutils_aligned_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	return err;
}

/*!
 * \brief Establish an IPv6 connection and perform the SATP key exchange.
 *
 * \details
 * The blocking IPv6 call establishes the channel and application authentication, runs the sender and receive worker,
 * and releases the connection before returning.
 *
 * \param ckey Borrowed initialized device credential, including a readable SATP_HASH_SIZE-byte passphrase (not a precomputed hash).
 * \param address A pointer to the server's IPv6 network address.
 * \param port The server's port number.
 * \param send_func Required sender callback; exclusively owns transmit operations during invocation. Return to request closure; do not close, dispose or retain the borrowed connection.
 * \param receive_callback Required receive callback; borrows authenticated data and connection for invocation only. Must not transmit, close, dispose or retain the connection.
 *
 * \return Returns a value of type \c satp_errors indicating the success or failure of the connection
 *         and key exchange process.
 */
satp_errors satp_client_connect_ipv6(satp_device_key* ckey,
	const qsc_ipinfo_ipv6_address* address, uint16_t port,
	void (*send_func)(satp_connection_state*),
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t))
{
	SATP_ASSERT(ckey != NULL);
	SATP_ASSERT(address != NULL);
	SATP_ASSERT(send_func != NULL);
	SATP_ASSERT(receive_callback != NULL);

	satp_kex_client_state* pcls;
	client_receiver_state* prcv;
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	satp_errors err;

	pcls = NULL;
	prcv = NULL;

	if (ckey != NULL && satp_credential_expiration_valid(ckey->expiration) == false)
	{
		return satp_error_key_expired;
	}

	satp_logger_acquire();

	if (ckey != NULL && ckey->spass != NULL && address != NULL && send_func != NULL && receive_callback != NULL && port != 0U)
	{
		prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));
		pcls = (satp_kex_client_state*)qsc_memutils_malloc(sizeof(satp_kex_client_state));

		if (prcv != NULL)
		{
			qsc_memutils_clear(prcv, sizeof(client_receiver_state));
		}

		if (pcls != NULL)
		{
			qsc_memutils_clear(pcls, sizeof(satp_kex_client_state));
		}

		if (prcv != NULL && pcls != NULL)
		{
			/* The embedded RCS state may require 64-byte alignment on AVX512. */
			prcv->pcns = (satp_connection_state*)qsc_memutils_aligned_alloc(QSC_SIMD_ALIGNMENT, sizeof(satp_connection_state));

			if (prcv->pcns != NULL)
			{
				qsc_memutils_clear(prcv->pcns, sizeof(satp_connection_state));
				prcv->callback = receive_callback;
				qsc_socket_client_initialize(&prcv->pcns->target);

				serr = qsc_socket_client_connect_ipv6(&prcv->pcns->target, address, port);

				if (serr == qsc_socket_exception_success)
				{
					/* initialize the client */
					err = satp_error_none;

					if (client_initialize(pcls, prcv->pcns, ckey) == true)
					{
						/* perform the key exchange */
						err = satp_kex_client_key_exchange(pcls, prcv->pcns);

						if (err == satp_error_none)
						{
							/* send the authentication request */
							if (client_authentication_request(prcv, ckey) == true)
							{
								/* Start the receiver before allowing the sender to use the connection. */
								trcv = qsc_async_thread_create(&client_receive_loop, prcv);

								if (trcv != 0)
								{
									send_func(prcv->pcns);
									(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
									qsc_async_thread_wait(trcv);
								}
								else
								{
									err = satp_error_allocation_failure;
									satp_log_message(satp_messages_allocate_fail);
								}
							}
							else
							{
								err = satp_error_authentication_failure;
							}

						}
					}
					else
					{
						satp_log_message(satp_messages_invalid_request);
						err = satp_error_invalid_input;
					}
				}
				else
				{
					satp_log_message(satp_messages_connection_fail);
					err = satp_error_connection_failure;
				}

				client_connection_dispose(prcv);
			}
			else
			{
				satp_log_message(satp_messages_allocate_fail);
				err = satp_error_allocation_failure;
			}
		}
		else
		{
			satp_log_message(satp_messages_allocate_fail);
			err = satp_error_allocation_failure;
		}
	}
	else
	{
		satp_log_message(satp_messages_invalid_request);
		err = satp_error_invalid_input;
	}

	satp_logger_release();

	if (pcls != NULL)
	{
		qsc_memutils_secure_erase(pcls, sizeof(satp_kex_client_state));
		qsc_memutils_alloc_free(pcls);
		pcls = NULL;
	}

	if (prcv != NULL)
	{
		if (prcv->pcns != NULL)
		{
			qsc_memutils_secure_erase(prcv->pcns, sizeof(satp_connection_state));
			qsc_memutils_aligned_free(prcv->pcns);
			prcv->pcns = NULL;
		}

		prcv->callback = NULL;
		qsc_memutils_alloc_free(prcv);
		prcv = NULL;
	}

	return err;
}

/*!
 * \brief Close the remote session and dispose of client resources.
 *
 * \details
 * This function closes the SATP client session by sending an error notification (if necessary) to the remote host,
 * and then disposing of the client state and releasing the associated socket resources.
 *
 * \param cns Exclusively owned connection state. Do not invoke while a worker can still access it.
 * \param error The SATP error code indicating the reason for closing the session.
 */
void satp_client_connection_close(satp_connection_state* cns, satp_errors error)
{
	if (cns != NULL)
	{
		satp_connection_close(cns, error, true);
		satp_connection_dispose(cns);
	}
}
