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


/*! \file residual_kex.c
 * \brief Isolated SATP v2 exchange regression using disposable credentials and in-memory transport.
 * \details Linker wrappers are test-only. No production network or entropy replacement is used.
 */
#include "satp.h"
#include "satpcipher.h"
#include <sys/socket.h>
#include <unistd.h>
#include "kex.h"
#include "satpcredential.h"
#include "acp.h"
#include "memutils.h"
#include "intutils.h"
#include "timestamp.h"
#include <stdio.h>

/* Exercise the private receive loops in this isolated executable without changing the ABI.
 * Their translation units are supplied here instead of being extracted from the native archive.
 */
#include "client.c"
#include "server.c"

/*! \brief Single-threaded receive script step, including attempted reads after termination. */
static unsigned int m_reads;
/*! \brief Count unexpected plaintext callbacks during the receive script. */
static unsigned int m_callbacks;
/*! \brief Count failed one-byte receive transforms. */
static unsigned int m_rx_failures;
/*! \brief Receive sequence observed by the server before disposal. */
static uint64_t m_shutdown_sequence;

/*! \brief Complete v2 request capacity. */
#define TEST_REQ (SATP_HEADER_SIZE + SATP_KID_SIZE + SATP_STOK_SIZE)
/*! \brief Complete v2 response capacity. */
#define TEST_RESP (SATP_HEADER_SIZE + SATP_STOK_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE)
/*! \brief Scripted request. */
static uint8_t m_request[TEST_REQ];
/*! \brief Scripted response. */
static uint8_t m_response[TEST_RESP];
/*! \brief Actual captured response length. */
static size_t m_rlen;
/*! \brief Next test-only entropy byte, chosen per invocation. */
static uint8_t m_next;
/*! \brief Entropy call number, client then server. */
static unsigned int m_entropy;
/*! \brief Fixture mode: 1 client expiry, 2 client entropy failure, 3 short request, 4 server expiry, 5 wrong branch, 6 exhausted leaf, 7 short server response. */
static unsigned int m_mode;
/*! \brief True during nested server driver. */
static bool m_server;
/*! \brief Exclusive isolated server state. */
static satp_connection_state m_sc;
/*! \brief Server result from the production driver. */
static satp_errors m_serr;
/*! \brief Synthetic server credential material. */
static satp_kex_server_state m_sv;
/*! \brief Candidate device identity returned by the server. */
static uint8_t m_did[SATP_DID_SIZE];

/*! \brief Supply deterministic disposable token bytes or selected entropy failure.
 * \param output Writable entropy output.
 * \param length Capacity in bytes.
 * \return True on simulated success.
 */
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	++m_entropy;

	if (m_mode == 2U && m_entropy == 1U)
	{
		return false;
	}

	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (m_entropy == 1U) ? 0x31U : m_next;
	}

	return true;
}

/*! \brief Route a complete handshake frame through the in-memory peer.
 * \param sock Unused borrowed socket identity.
 * \param input Readable frame.
 * \param length Frame length.
 * \param flag Unused send flags.
 * \return Accepted byte count.
 */
size_t __wrap_qsc_socket_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag)
{
	(void)sock;
	(void)flag;

	if (m_server == true)
	{
		if (length != sizeof(m_response))
		{
			return 0U;
		}

		if (m_mode == 7U)
		{
			return length - 1U;
		}

		qsc_memutils_copy(m_response, input, length);
		m_rlen = length;
	}
	else
	{
		if (length != sizeof(m_request))
		{
			return 0U;
		}

		if (m_mode == 3U)
		{
			return length - 1U;
		}

		qsc_memutils_copy(m_request, input, length);

		if (m_mode == 6U)
		{
			qsc_memutils_set_value(m_request + SATP_HEADER_SIZE + SATP_DID_SIZE, SATP_KEY_ID_SIZE, 0xFFU);
		}
		m_server = true;
		m_serr = satp_kex_server_key_exchange_bound(&m_sv, &m_sc, m_did);
		m_server = false;
	}

	return length;
}

/*! \brief Deliver a complete captured frame or scripted failure.
 * \param sock Unused borrowed socket.
 * \param output Writable frame capacity.
 * \param length Requested bytes.
 * \param flag Unused receive flags.
 * \return Delivered byte count.
 */
size_t __wrap_qsc_socket_receive_all(const qsc_socket* sock, uint8_t* output, size_t length, qsc_socket_receive_flags flag)
{
	(void)sock;
	(void)flag;

	if (m_mode == 8U && length != sizeof(m_request))
	{
		++m_reads;

		if ((m_reads == 1U || m_reads == 3U) && length == SATP_HEADER_SIZE)
		{
			satp_network_packet pkt = { 0U };

			/* The wrong sequence must be ignored without using the cipher.
			 * The following correctly framed record reaches the failing transform.
			 */
			satp_packet_header_create(&pkt, satp_flag_error_condition, m_reads == 1U ? 9U : 2U, SATP_MACTAG_SIZE + 1U);
			satp_packet_header_serialize(&pkt, output);
			return length;
		}

		if ((m_reads == 2U || m_reads == 4U) && length == SATP_MACTAG_SIZE + 1U)
		{
			qsc_memutils_clear(output, length);
			return length;
		}

		return 0U;
	}

	if (m_server == true && length == sizeof(m_request))
	{
		qsc_memutils_copy(output, m_request, length);
		return length;
	}

	if (m_server == false && length == m_rlen && m_rlen == sizeof(m_response))
	{
		qsc_memutils_copy(output, m_response, length);

		return length;
	}

	return 0U;
}


/*! \brief Drive a new v2 failure to its documented terminal result.
 * \param mode Selected synthetic fault.
 * \param client_expected Required client status.
 * \param server_expected Required server status, or general failure if not invoked.
 * \param entropy_expected Required number of entropy calls.
 * \return True only if no complete response, no established state and expected cleanup.
 */
static bool residual_exchange(unsigned int mode, satp_errors client_expected, satp_errors server_expected, unsigned int entropy_expected)
{
	satp_kex_client_state cls = { 0U };
	satp_connection_state cc = { 0U };
	satp_errors cerr;
	bool res;

	qsc_memutils_clear(&m_sc, sizeof(m_sc));
	qsc_memutils_clear(&m_sv, sizeof(m_sv));
	qsc_memutils_clear(m_did, sizeof(m_did));
	qsc_memutils_clear(m_response, sizeof(m_response));
	qsc_memutils_clear(m_request, sizeof(m_request));
	m_rlen = 0U;
	m_next = 0x51U;
	m_mode = mode;
	m_entropy = 0U;
	m_server = false;
	m_serr = satp_error_general_failure;
	cc.target.connection = QSC_UNINITIALIZED_SOCKET;
	m_sc.target.connection = QSC_UNINITIALIZED_SOCKET;
	cls.expiration = qsc_timestamp_epochtime_seconds() + 3600U;
	m_sv.expiration = cls.expiration;
	cls.kid[0U] = 0x42U;
	m_sv.sid[0U] = cls.kid[0U];
	m_sv.sdk[0U] = 0xA1U;
	m_sv.stc[0U] = 0xB2U;
	qsc_memutils_copy(cls.stc, m_sv.stc, SATP_SALT_SIZE);
	res = satp_extract_device_key(cls.dk, m_sv.sdk, cls.kid);

	if (res == true)
	{
		if (mode == 1U)
		{
			cls.expiration = 0U;
		}
		else if (mode == 4U)
		{
			m_sv.expiration = 0U;
		}
		else if (mode == 5U)
		{
			m_sv.sid[0U] ^= 1U;
		}

		cerr = satp_kex_client_key_exchange(&cls, &cc);
		res = cerr == client_expected && m_serr == server_expected && m_entropy == entropy_expected &&
			m_rlen == 0U && cc.exflag == satp_flag_none && m_sc.exflag == satp_flag_none &&
			qsc_memutils_zeroed(cls.dk, SATP_DKEY_SIZE) && qsc_memutils_zeroed(cls.hp, SATP_STOK_SIZE) &&
			qsc_memutils_zeroed(m_did, sizeof(m_did));

		if (server_expected != satp_error_general_failure)
		{
			res = res && qsc_memutils_zeroed(m_sv.sdk, SATP_SKEY_SIZE);
		}

		if (res == false)
		{
			printf("mode=%u client=%u expected=%u server=%u expected=%u entropy=%u response=%zu\n",
				mode, (unsigned int)cerr, (unsigned int)client_expected, (unsigned int)m_serr,
				(unsigned int)server_expected, m_entropy, m_rlen);
		}
	}

	satp_connection_dispose(&cc);
	satp_connection_dispose(&m_sc);
	qsc_memutils_secure_erase(&m_sv, sizeof(m_sv));

	return res;
}

/*! \brief Reject expired client state before sending. \return True on exact rejection. */
static bool test_expired_client(void)
{
	return residual_exchange(1U, satp_error_key_expired, satp_error_general_failure, 0U);
}

/*! \brief Reject unavailable client entropy before sending. \return True on exact rejection. */
static bool test_client_entropy(void)
{
	return residual_exchange(2U, satp_error_random_failure, satp_error_general_failure, 1U);
}

/*! \brief Reject incomplete client transmit. \return True on exact rejection. */
static bool test_short_request(void)
{
	return residual_exchange(3U, satp_error_transmit_failure, satp_error_general_failure, 1U);
}

/*! \brief Reject expired server credential. \return True on exact rejection. */
static bool test_expired_server(void)
{
	return residual_exchange(4U, satp_error_receive_failure, satp_error_key_expired, 1U);
}

/*! \brief Reject a request for a different server branch. \return True on exact rejection. */
static bool test_wrong_branch(void)
{
	return residual_exchange(5U, satp_error_receive_failure, satp_error_key_not_recognized, 1U);
}

/*! \brief Reject an out-of-range leaf index. \return True on exact rejection. */
static bool test_exhausted_leaf(void)
{
	return residual_exchange(6U, satp_error_receive_failure, satp_error_key_expired, 1U);
}

/*! \brief Reject a short server transmit. \return True on exact rejection. */
static bool test_short_server_response(void)
{
	return residual_exchange(7U, satp_error_receive_failure, satp_error_transmit_failure, 2U);
}

/*! \brief Fixture-only flag to inject a terminal transformation failure. */
static bool m_transform_failure;

/*! \brief Number of injected failures, used to verify the injection was reached. */
static unsigned int m_transform_failures;

#if defined(SATP_USE_RCS_ENCRYPTION)
/*! \brief Call the actual pinned RCS primitive. \param ctx Owned state. \param output Writable record. \param input Readable input. \param length Plaintext length. \return Transform status. */
extern bool __real_qsc_rcs_transform(qsc_rcs_state* ctx, uint8_t* output, const uint8_t* input, size_t length);

/*! \brief Inject one failing RCS transformation, otherwise use the real primitive. \param ctx Owned state. \param output Writable record. \param input Readable input. \param length Plaintext length. \return Transform status. */
bool __wrap_qsc_rcs_transform(qsc_rcs_state* ctx, uint8_t* output, const uint8_t* input, size_t length)
#else
/*! \brief Call the actual pinned AES-GCM primitive. \param ctx Owned state. \param output Writable record. \param input Readable input. \param length Plaintext length. \return Transform status. */
extern bool __real_qsc_aes_gcm256_transform(qsc_aes_gcm256_state* ctx, uint8_t* output, const uint8_t* input, size_t length);

/*! \brief Inject one failing AES-GCM transformation, otherwise use the real primitive. \param ctx Owned state. \param output Writable record. \param input Readable input. \param length Plaintext length. \return Transform status. */
bool __wrap_qsc_aes_gcm256_transform(qsc_aes_gcm256_state* ctx, uint8_t* output, const uint8_t* input, size_t length)
#endif
{
	if (m_mode == 8U && length == 1U)
	{
		++m_rx_failures;
		return false;
	}

	if (m_transform_failure == true)
	{
		++m_transform_failures;
		qsc_memutils_set_value(output, length + SATP_MACTAG_SIZE, 0xA5U);
		return false;
	}

#if defined(SATP_USE_RCS_ENCRYPTION)
	return __real_qsc_rcs_transform(ctx, output, input, length);
#else
	return __real_qsc_aes_gcm256_transform(ctx, output, input, length);
#endif
}

/*! \brief Verify failed record consumes sequence, erases output and requires silent terminal close.
 * \return True only on exact failure, no wire output and orderly state disposal.
 */
static bool test_terminal_transform(void)
{
	satp_connection_state cns = { 0U };
	satp_cipher_keyparams kp = { 0U };
	satp_network_packet pkt = { 0U };
	uint8_t key[SATP_SKEY_SIZE] = { 0xA1U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0xB2U };
	uint8_t body[1U + SATP_MACTAG_SIZE] = { 0U };
	uint8_t byte = 0x31U;
	int fd[2U];
	bool res;

	res = socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0;

	if (res == true)
	{
		cns.target.connection = fd[0U];
		cns.target.connection_status = qsc_socket_state_connected;
		cns.exflag = satp_flag_session_established;
		cns.txseq = 3U;
		kp.key = key;
		kp.keylen = sizeof(key);
		kp.nonce = nonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
		kp.noncelen = sizeof(nonce);
#endif
		satp_cipher_initialize(&cns.txcpr, &kp, true);
		pkt.pmessage = body;
		m_transform_failure = true;
		m_transform_failures = 0U;
		res = satp_encrypt_packet(&cns, &byte, 1U, &pkt) == satp_error_cipher_auth_failure &&
			cns.txseq == 4U && pkt.flag == satp_flag_none && pkt.msglen == 0U &&
			qsc_memutils_zeroed(body, sizeof(body)) && m_transform_failures == 1U;
		m_transform_failure = false;

		/* Caller contract: no transmit, retry or encrypted notification. */
		satp_connection_close(&cns, satp_error_cipher_auth_failure, false);
		res = res && recv(fd[1U], &byte, 1U, MSG_DONTWAIT) == 0;
		(void)close(fd[1U]);
		satp_connection_dispose(&cns);
		res = res && cns.exflag == satp_flag_none && cns.txseq == 0U && cns.rxseq == 0U;
	}

	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));

	return res;
}

/*! \brief Reject any unexpected plaintext delivered during the error-record fixture.
 * \param cns Borrowed connection. \param message Borrowed plaintext. \param length Plaintext length.
 */
static void residual_receive(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	(void)cns;
	(void)message;
	(void)length;
	++m_callbacks;
}

/*! \brief Capture the last receive sequence before the worker releases the slot.
 * \param cns Borrowed connection valid only for this notification.
 */
static void residual_disconnect(satp_connection_state* cns)
{
	m_shutdown_sequence = cns->rxseq;
}

/*! \brief Verify the client stops reading after a failed error-record transform.
 * \return True for one rejected header, one transform and no further receive or plaintext.
 */
static bool test_rx_client(void)
{
	satp_connection_state cns = { 0U };
	client_receiver_state receiver = { 0U };
	satp_cipher_keyparams kp = { 0U };
	uint8_t key[SATP_SKEY_SIZE] = { 0x11U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0x22U };
	bool res;

	m_mode = 8U;
	m_server = false;
	m_callbacks = 0U;
	m_reads = 0U;
	m_rx_failures = 0U;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	kp.noncelen = sizeof(nonce);
#endif
	satp_cipher_initialize(&cns.rxcpr, &kp, false);
	cns.rxseq = 1U;
	cns.exflag = satp_flag_session_established;
	cns.target.connection = QSC_UNINITIALIZED_SOCKET;
	cns.target.connection_status = qsc_socket_state_connected;
	receiver.pcns = &cns;
	receiver.callback = &residual_receive;
	client_receive_loop(&receiver);
	res = m_reads == 4U && m_rx_failures == 1U && m_callbacks == 0U && cns.rxseq == 1U;
	printf("Client reads=%u failed transforms=%u callbacks=%u sequence=%llu\n",
		m_reads, m_rx_failures, m_callbacks, (unsigned long long)cns.rxseq);
	satp_connection_dispose(&cns);
	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));

	return res;
}

/*! \brief Verify the server stops on a failed error-record transform and returns its slot.
 * \return True only if the worker exits at the correct read with receive sequence unchanged.
 */
static bool test_rx_server(void)
{
	satp_server_key key = { 0U };
	satp_network_packet request = { 0U };
	satp_connection_state* cns;
	server_receiver_state* receiver;
	bool res;

	m_mode = 8U;
	m_server = true;
	m_callbacks = 0U;
	m_reads = 0U;
	m_rx_failures = 0U;
	m_shutdown_sequence = UINT64_MAX;
	m_rlen = 0U;
	m_next = 0x31U;
	key.expiration = qsc_timestamp_epochtime_seconds() + 600U;
	key.sid[0U] = 0x42U;
	key.sdk[0U] = 0x61U;
	key.stc[0U] = 0x73U;
	qsc_memutils_clear(m_request, sizeof(m_request));
	satp_packet_header_create(&request, satp_flag_connect_request, 0U, SATP_KID_SIZE + SATP_STOK_SIZE);
	satp_packet_header_serialize(&request, m_request);
	m_request[SATP_HEADER_SIZE] = key.sid[0U];
	m_request[SATP_HEADER_SIZE + SATP_KID_SIZE] = 0x14U;
	res = false;

	if (satp_connections_initialize(1U) == true)
	{
		cns = satp_connections_next();

		if (cns != NULL)
		{
			receiver = (server_receiver_state*)qsc_memutils_malloc(sizeof(*receiver));

			if (receiver != NULL)
			{
				qsc_memutils_clear(receiver, sizeof(*receiver));
				cns->target.connection_status = qsc_socket_state_connected;
				receiver->pcns = cns;
				receiver->skey = &key;
				receiver->disconnect_callback = &residual_disconnect;
				receiver->receive_callback = &residual_receive;
				server_receive_loop(receiver);
				res = m_rlen == sizeof(m_response) && m_reads == 4U && m_rx_failures == 1U &&
					m_callbacks == 0U && m_shutdown_sequence == 1U && satp_connections_available() == 1U;
			}
			else
			{
				satp_connections_close_reset(cns->cid);
			}
		}

		satp_connections_dispose();
	}

	printf("Server reads=%u failed transforms=%u callbacks=%u sequence=%llu\n",
		m_reads, m_rx_failures, m_callbacks, (unsigned long long)m_shutdown_sequence);
	qsc_memutils_secure_erase(&key, sizeof(key));
	m_server = false;
	m_mode = 0U;

	return res;
}

/*! \brief Execute only new named residual cases sequentially. \return Zero only if all cases pass. */
int main(void)
{
	unsigned int failures = 0U;

	printf("SATP residual v2 failure qualification | %s\n", SATP_CONFIG_STRING);

	if (test_expired_client() == true)
	{
		printf("[PASS] SATP-RES-K01 Expired client credential\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K01 Expired client credential\n");
		++failures;
	}

	if (test_client_entropy() == true)
	{
		printf("[PASS] SATP-RES-K02 Client entropy unavailable\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K02 Client entropy unavailable\n");
		++failures;
	}

	if (test_short_request() == true)
	{
		printf("[PASS] SATP-RES-K03 Incomplete client transmit\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K03 Incomplete client transmit\n");
		++failures;
	}

	if (test_expired_server() == true)
	{
		printf("[PASS] SATP-RES-K04 Expired server credential\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K04 Expired server credential\n");
		++failures;
	}

	if (test_wrong_branch() == true)
	{
		printf("[PASS] SATP-RES-K05 Wrong server branch\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K05 Wrong server branch\n");
		++failures;
	}

	if (test_exhausted_leaf() == true)
	{
		printf("[PASS] SATP-RES-K06 Out-of-range leaf\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K06 Out-of-range leaf\n");
		++failures;
	}

	if (test_short_server_response() == true)
	{
		printf("[PASS] SATP-RES-K07 Incomplete server transmit\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-K07 Incomplete server transmit\n");
		++failures;
	}

	if (test_terminal_transform() == true)
	{
		printf("[PASS] SATP-RES-S01 Terminal transform failure, reserved sequence, erased output and silent close\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-S01 Terminal transform failure, reserved sequence, erased output and silent close\n");
		++failures;
	}

	satp_logger_initialize("");

	if (test_rx_client() == true)
	{
		printf("[PASS] SATP-RES-RXC Client terminal error transform and rejected-header distinction\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-RXC Client error transform or receive boundary\n");
		++failures;
	}

	if (test_rx_server() == true)
	{
		printf("[PASS] SATP-RES-RXS Server terminal error transform and slot release\n");
	}
	else
	{
		printf("[FAIL] SATP-RES-RXS Server error transform or worker release\n");
		++failures;
	}

	satp_logger_dispose();
	printf("Summary: %u passed, %u failed\n", 10U - failures, failures);

	return failures == 0U ? 0 : 1;
}
