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

/*! \file kex.c
 * \brief Native SATP session establishment implementation.
 */

#include "kex.h"
#include "satpcipher.h"
#include "satpcredential.h"
#include "socket.h"
#include "acp.h"

/*! \def SATP_CONNECT_REQUEST_MESSAGE_SIZE
 * \brief Fixed encoded body size for the request.
 */
#define SATP_CONNECT_REQUEST_MESSAGE_SIZE (SATP_KID_SIZE + SATP_STOK_SIZE)
/*! \def SATP_CONNECT_REQUEST_PACKET_SIZE
 * \brief Fixed encoded packet size for the request.
 */
#define SATP_CONNECT_REQUEST_PACKET_SIZE (SATP_HEADER_SIZE + SATP_CONNECT_REQUEST_MESSAGE_SIZE)
/*! \def SATP_CLIENT_PACKET_BUFFER_SIZE
 * \brief Fixed encoded packet size for the client exchange.
 */
#define SATP_CLIENT_PACKET_BUFFER_SIZE (SATP_CONNECT_REQUEST_PACKET_SIZE)
/*! \def SATP_CONNECT_RESPONSE_MESSAGE_SIZE
 * \brief Fixed encoded body size for the response.
 */
#define SATP_CONNECT_RESPONSE_MESSAGE_SIZE (SATP_STOK_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE)
/*! \def SATP_CONNECT_RESPONSE_PACKET_SIZE
 * \brief Fixed encoded packet size for the response.
 */
#define SATP_CONNECT_RESPONSE_PACKET_SIZE (SATP_HEADER_SIZE + SATP_CONNECT_RESPONSE_MESSAGE_SIZE)

/*! \def SATP_KEX_VERSION
 * \brief Handshake context version; independent of the credential derivation profile.
 */
#define SATP_KEX_VERSION 2U
/*! \def SATP_KEX_CONTEXT_SIZE
 * \brief Fixed version, profile, identity and two-token context size.
 */
#define SATP_KEX_CONTEXT_SIZE (1U + SATP_CONFIG_SIZE + SATP_KID_SIZE + (2U * SATP_STOK_SIZE))

/*!
 * \brief Install v2 directional cipher states and derive the expected confirmation.
 * \param cns Exclusive writable connection state.
 * \param hc Writable SATP_HASH_SIZE-byte confirmation buffer.
 * \param dk Readable SATP_DKEY_SIZE-byte device leaf.
 * \param stc Readable SATP_SALT_SIZE-byte validation secret.
 * \param kid Readable SATP_KID_SIZE-byte identity.
 * \param nh Readable SATP_STOK_SIZE-byte client token.
 * \param ns Readable SATP_STOK_SIZE-byte server token.
 * \param client True for the client direction mapping.
 * \note Call after validated complete token acquisition. Temporary key material is erased.
 */
static void kex_session_initialize(satp_connection_state* cns, uint8_t* hc, const uint8_t* dk, const uint8_t* stc,
	const uint8_t* kid, const uint8_t* nh, const uint8_t* ns, bool client)
{
	uint8_t context[SATP_KEX_CONTEXT_SIZE] = { 0U };
	uint8_t prnd[(SATP_SKEY_SIZE + SATP_NONCE_SIZE) * 2U] = { 0U };
	satp_cipher_keyparams kp = { 0U };

	context[0U] = SATP_KEX_VERSION;
	qsc_memutils_copy(context + 1U, SATP_CONFIG_STRING, SATP_CONFIG_SIZE);
	qsc_memutils_copy(context + 1U + SATP_CONFIG_SIZE, kid, SATP_KID_SIZE);
	qsc_memutils_copy(context + 1U + SATP_CONFIG_SIZE + SATP_KID_SIZE, nh, SATP_STOK_SIZE);
	qsc_memutils_copy(context + 1U + SATP_CONFIG_SIZE + SATP_KID_SIZE + SATP_STOK_SIZE, ns, SATP_STOK_SIZE);

	qsc_cshake256_compute(prnd, sizeof(prnd), dk, SATP_DKEY_SIZE, (const uint8_t*)SATP_CONFIG_STRING, SATP_CONFIG_SIZE, context, sizeof(context));
	qsc_cshake256_compute(hc, SATP_HASH_SIZE, context, sizeof(context), dk, SATP_DKEY_SIZE, stc, SATP_SALT_SIZE);

	kp.key = prnd;
	kp.keylen = SATP_SKEY_SIZE;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	kp.noncelen = SATP_NONCE_SIZE;
#endif
	kp.nonce = prnd + SATP_SKEY_SIZE;
	kp.info = NULL;
	kp.infolen = 0U;

	if (client == true)
	{
		satp_cipher_initialize(&cns->txcpr, &kp, true);
	}
	else
	{
		satp_cipher_initialize(&cns->rxcpr, &kp, false);
	}

	kp.key = prnd + SATP_SKEY_SIZE + SATP_NONCE_SIZE;
	kp.nonce = prnd + SATP_SKEY_SIZE + SATP_NONCE_SIZE + SATP_SKEY_SIZE;

	if (client == true)
	{
		satp_cipher_initialize(&cns->rxcpr, &kp, false);
	}
	else
	{
		satp_cipher_initialize(&cns->txcpr, &kp, true);
	}

	qsc_memutils_secure_erase(&kp, sizeof(kp));
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase(context, sizeof(context));
}

/*!
 * \brief Erase temporary client key-exchange material.
 * \param cls Owned client key-exchange state, or NULL.
 */
static void client_kex_reset(satp_kex_client_state* cls)
{
	SATP_ASSERT(cls != NULL);

	if (cls != NULL)
	{
		qsc_memutils_secure_erase(cls->dk, SATP_DKEY_SIZE);
		qsc_memutils_secure_erase(cls->hc, SATP_HASH_SIZE);
		qsc_memutils_secure_erase(cls->hp, SATP_HASH_SIZE);
		qsc_memutils_secure_erase(cls->kid, SATP_KID_SIZE);
		qsc_memutils_secure_erase(cls->stc, SATP_SALT_SIZE);
		cls->kidx = 0;
		cls->expiration = 0U;
	}
}

/*!
 * \brief Prepare the native client request and retain its session token until the response.
 * \param cls Initialized client key exchange state.
 * \param cns Exclusively owned connection state.
 * \param packetout Caller-owned packet with request-body capacity.
 * \return SATP status; no packet may be sent on failure.
 */
satp_errors client_connect_request(satp_kex_client_state* cls, satp_connection_state* cns, satp_network_packet* packetout)
{
	SATP_ASSERT(cls != NULL);
	SATP_ASSERT(cns != NULL);
	SATP_ASSERT(packetout != NULL);

	satp_errors err;

	err = satp_error_general_failure;

	if (cls != NULL && cns != NULL && packetout != NULL && packetout->pmessage != NULL)
	{
		if (satp_credential_expiration_valid(cls->expiration) == false)
		{
			cns->exflag = satp_flag_none;
			err = satp_error_key_expired;
		}
		else if (qsc_acp_generate(cls->hp, SATP_STOK_SIZE) == true)
		{
			qsc_memutils_copy(packetout->pmessage, cls->kid, SATP_KID_SIZE);
			qsc_memutils_copy(packetout->pmessage + SATP_KID_SIZE, cls->hp, SATP_STOK_SIZE);
			satp_packet_header_create(packetout, satp_flag_connect_request, cns->txseq, SATP_CONNECT_REQUEST_MESSAGE_SIZE);
			cns->exflag = satp_flag_connect_request;
			err = satp_error_none;
		}
		else
		{
			qsc_memutils_secure_erase(cls->hp, SATP_STOK_SIZE);
			cns->exflag = satp_flag_none;
			err = satp_error_random_failure;
		}
	}

	return err;
}

/*!
 * \brief Erase temporary server key-exchange material.
 * \param svs Owned server key-exchange state, or NULL.
 */
static void server_kex_reset(satp_kex_server_state* svs)
{
	SATP_ASSERT(svs != NULL);

	if (svs != NULL)
	{
		qsc_memutils_secure_erase(svs->sid, SATP_SID_SIZE);
		qsc_memutils_secure_erase(svs->hc, SATP_HASH_SIZE);
		qsc_memutils_secure_erase(svs->sdk, SATP_SKEY_SIZE);
		qsc_memutils_secure_erase(svs->sp, SATP_HASH_SIZE);
		qsc_memutils_secure_erase(svs->stc, SATP_SALT_SIZE);
		svs->expiration = 0U;
	}
}

/*!
 * \brief Prepare the native server session confirmation.
 * \param svs Initialized server exchange state.
 * \param cns Exclusively owned connection state.
 * \param packetin Validated, complete request packet.
 * \param packetout Caller-owned packet with response-body capacity.
 * \return SATP status; do not send on failure.
 */
static satp_errors server_connect_response(satp_kex_server_state* svs, satp_connection_state* cns, const satp_network_packet* packetin, satp_network_packet* packetout)
{
	uint8_t dk[SATP_DKEY_SIZE] = { 0U };
	uint8_t kid[SATP_KID_SIZE] = { 0U };
	uint8_t nh[SATP_STOK_SIZE] = { 0U };
	uint8_t ns[SATP_STOK_SIZE] = { 0U };
	uint8_t shdr[SATP_HEADER_SIZE] = { 0U };
	satp_errors err;

	err = satp_error_general_failure;

	if (svs != NULL && cns != NULL && packetin != NULL && packetout != NULL &&
		packetin->pmessage != NULL && packetout->pmessage != NULL && packetin->msglen == SATP_CONNECT_REQUEST_MESSAGE_SIZE)
	{
		qsc_memutils_copy(kid, packetin->pmessage, SATP_KID_SIZE);
		qsc_memutils_copy(nh, packetin->pmessage + SATP_KID_SIZE, SATP_STOK_SIZE);

		if (satp_credential_expiration_valid(svs->expiration) == false)
		{
			err = satp_error_key_expired;
		}
		else if (qsc_memutils_are_equal(svs->sid, kid, SATP_SID_SIZE) == false)
		{
			err = satp_error_key_not_recognized;
		}
		else if (satp_extract_device_key(dk, svs->sdk, kid) == false)
		{
			err = satp_error_key_expired;
		}
		else if (qsc_acp_generate(ns, SATP_STOK_SIZE) == false)
		{
			err = satp_error_random_failure;
		}
		else
		{
			kex_session_initialize(cns, svs->hc, dk, svs->stc, kid, nh, ns, false);

			satp_packet_header_create(packetout, satp_flag_connect_response, cns->txseq, SATP_CONNECT_RESPONSE_MESSAGE_SIZE);
			qsc_memutils_copy(packetout->pmessage, ns, SATP_STOK_SIZE);
			satp_packet_header_serialize(packetout, shdr);

			if (satp_cipher_record_transform(&cns->txcpr, packetout->pmessage + SATP_STOK_SIZE, svs->hc, SATP_HASH_SIZE, shdr) == true)
			{
				cns->exflag = satp_flag_connect_request;
				err = satp_error_none;
			}
			else
			{
				err = satp_error_cipher_auth_failure;
			}
		}
	}

	qsc_memutils_secure_erase(dk, sizeof(dk));
	qsc_memutils_secure_erase(ns, sizeof(ns));

	return err;
}

/*!
 * \brief Execute the client-side SATP session establishment.
 * \param cls Initialized, exclusively owned client key exchange state; reset before return after a valid call.
 * \param cns Initialized connected SATP connection state, exclusively owned during the exchange.
 * \return SATP error status; success indicates channel establishment, not application authorization.
 * \note Internal native interface; no independent concurrent use of the connection.
 */
satp_errors satp_kex_client_key_exchange(satp_kex_client_state* cls, satp_connection_state* cns)
{
	SATP_ASSERT(cls != NULL);
	SATP_ASSERT(cns != NULL);

	satp_network_packet reqt = { 0 };
	satp_network_packet resp = { 0 };
	uint8_t mreqt[SATP_CONNECT_REQUEST_PACKET_SIZE] = { 0U };
	uint8_t mresp[SATP_CONNECT_RESPONSE_PACKET_SIZE] = { 0U };
	size_t rlen;
	size_t slen;
	satp_errors err;

	err = satp_error_invalid_input;

	if (cls != NULL && cns != NULL)
	{
		/* Preserve the QSTP non-fatal timeout configuration behavior. */
		(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 30000);

		reqt.pmessage = mreqt + SATP_HEADER_SIZE;
		/* create the connection request packet */
		err = client_connect_request(cls, cns, &reqt);
		/* convert the header to bytes */
		satp_packet_header_serialize(&reqt, mreqt);

		if (err == satp_error_none)
		{
			/* send the connection request */
			slen = qsc_socket_send_all(&cns->target, mreqt, SATP_CONNECT_REQUEST_PACKET_SIZE, qsc_socket_send_flag_none);
			/* clear the request packet */
			satp_packet_clear(&reqt);

			if (slen == SATP_CONNECT_REQUEST_PACKET_SIZE)
			{
				cns->txseq += 1U;
				/* blocking receive waits for server */
				rlen = qsc_socket_receive_all(&cns->target, mresp, SATP_CONNECT_RESPONSE_PACKET_SIZE, qsc_socket_receive_flag_none);

				if (rlen == SATP_CONNECT_RESPONSE_PACKET_SIZE)
				{
					/* convert server response to packet */
					satp_packet_header_deserialize(mresp, &resp);
					resp.pmessage = mresp + SATP_HEADER_SIZE;
					/* validate the packet header */
					err = satp_packet_header_validate(&resp, satp_flag_connect_response, cns->rxseq, SATP_CONNECT_RESPONSE_MESSAGE_SIZE);

					if (err == satp_error_none)
					{
						uint8_t phash[SATP_HASH_SIZE] = { 0U };
						uint8_t shdr[SATP_HEADER_SIZE] = { 0U };

						kex_session_initialize(cns, cls->hc, cls->dk, cls->stc, cls->kid, cls->hp, resp.pmessage, true);
						satp_packet_header_serialize(&resp, shdr);

						/* The clear server token is bound by the derived state and confirmation. */
						if (satp_cipher_record_transform(&cns->rxcpr, phash, resp.pmessage + SATP_STOK_SIZE, SATP_HASH_SIZE, shdr) == true)
						{
							/* verify the server schash */
							if (qsc_intutils_verify(phash, cls->hc, SATP_HASH_SIZE) == 0)
							{
								cns->rxseq += 1U;
							}
							else
							{
								err = satp_error_authentication_failure;
							}
						}
						else
						{
							err = satp_error_decryption_failure;
						}

						qsc_memutils_secure_erase(phash, sizeof(phash));
					}
				}
				else
				{
					err = satp_error_receive_failure;
				}
			}
			else
			{
				err = satp_error_transmit_failure;
			}
		}

		client_kex_reset(cls);
		(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 0);

		if (err == satp_error_none)
		{
			cns->exflag = satp_flag_session_established;
		}
		else
		{
			satp_cipher_dispose(&cns->txcpr);
			satp_cipher_dispose(&cns->rxcpr);
			cns->exflag = satp_flag_none;

			if (cns->target.connection_status == qsc_socket_state_connected)
			{
				satp_send_network_error(&cns->target, err);
				qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}

		}
	}

	return err;
}

/*!
 * \brief Execute the server-side SATP session establishment.
 * \param svs Initialized, exclusively owned server key exchange state; reset before return after a valid call.
 * \param cns Initialized connected SATP connection state, exclusively owned during the exchange.
 * \param did Writable SATP_DID_SIZE-byte candidate identity; cleared on failure.
 * \return SATP error status; success indicates channel establishment, not application authorization.
 * \note Internal native interface; no independent concurrent use of the connection.
 */
satp_errors satp_kex_server_key_exchange_bound(satp_kex_server_state* svs, satp_connection_state* cns, uint8_t* did)
{
	SATP_ASSERT(svs != NULL);
	SATP_ASSERT(cns != NULL);

	satp_network_packet reqt = { 0 };
	satp_network_packet resp = { 0 };
	uint8_t mreqt[SATP_CONNECT_REQUEST_PACKET_SIZE] = { 0 };
	uint8_t mresp[SATP_CONNECT_RESPONSE_PACKET_SIZE] = { 0 };
	size_t rlen;
	size_t slen;
	satp_errors err;

	err = satp_error_invalid_input;

	if (did != NULL)
	{
		qsc_memutils_clear(did, SATP_DID_SIZE);
	}

	if (svs != NULL && cns != NULL && did != NULL)
	{
		/* Preserve the QSTP non-fatal timeout configuration behavior. */
		(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 30000);

		/* blocking receive waits for client */
		rlen = qsc_socket_receive_all(&cns->target, mreqt, SATP_CONNECT_REQUEST_PACKET_SIZE, qsc_socket_receive_flag_none);

		if (rlen == SATP_CONNECT_REQUEST_PACKET_SIZE)
		{
			/* convert server response to packet */
			satp_packet_header_deserialize(mreqt, &reqt);
			reqt.pmessage = mreqt + SATP_HEADER_SIZE;

			/* validate the packet header */
			err = satp_packet_header_validate(&reqt, satp_flag_connect_request, cns->rxseq, SATP_CONNECT_REQUEST_MESSAGE_SIZE);

			if (err == satp_error_none)
			{
				cns->rxseq += 1U;
				resp.pmessage = mresp + SATP_HEADER_SIZE;
				/* create the connection request packet */
				err = server_connect_response(svs, cns, &reqt, &resp);
				/* convert the header to bytes */
				satp_packet_header_serialize(&resp, mresp);
			}
		}
		else
		{
			err = satp_error_receive_failure;
		}

		if (err == satp_error_none)
		{
			/* send the connection response */
			slen = qsc_socket_send_all(&cns->target, mresp, SATP_CONNECT_RESPONSE_PACKET_SIZE, qsc_socket_send_flag_none);

			if (slen == SATP_CONNECT_RESPONSE_PACKET_SIZE)
			{
				cns->txseq += 1U;
			}
			else
			{
				err = satp_error_transmit_failure;
			}
		}

		server_kex_reset(svs);
		(void)qsc_socket_set_option(&cns->target, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 0);

		if (err == satp_error_none)
		{
			qsc_memutils_copy(did, mreqt + SATP_HEADER_SIZE, SATP_DID_SIZE);
			cns->exflag = satp_flag_session_established;
		}
		else
		{
			satp_cipher_dispose(&cns->txcpr);
			satp_cipher_dispose(&cns->rxcpr);
			cns->exflag = satp_flag_none;

			if (cns->target.connection_status == qsc_socket_state_connected)
			{
				satp_send_network_error(&cns->target, err);
				qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}

		}
	}

	return err;
}

/*! \brief Establish the native server channel using the legacy exchange interface.
 * \param svs Initialized exclusively owned exchange state; reset on completion.
 * \param cns Initialized exclusively owned connected state.
 * \return Native exchange status; success does not grant application authorization.
 */
satp_errors satp_kex_server_key_exchange(satp_kex_server_state* svs, satp_connection_state* cns)
{
	uint8_t did[SATP_DID_SIZE] = { 0U };

	return satp_kex_server_key_exchange_bound(svs, cns, did);
}
