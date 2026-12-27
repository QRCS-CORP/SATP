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


/*! \file kex_v2.c
 * \brief Isolated SATP v2 exchange regression using disposable credentials and in-memory transport.
 * \details Linker wrappers are test-only. No production network or entropy replacement is used.
 */
#include "satp.h"
#include "kex.h"
#include "satpcredential.h"
#include "acp.h"
#include "memutils.h"
#include "intutils.h"
#include "timestamp.h"
#include <stdio.h>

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
/*! \brief Fixture mode: 0 normal, 1 server entropy error, 2 modified token, 3 short response. */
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

	if (m_mode == 1U && m_entropy == 2U)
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

		qsc_memutils_copy(m_response, input, length);
		m_rlen = length;
	}
	else
	{
		if (length != sizeof(m_request))
		{
			return 0U;
		}

		qsc_memutils_copy(m_request, input, length);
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

	if (m_server == true && length == sizeof(m_request))
	{
		qsc_memutils_copy(output, m_request, length);
		return length;
	}

	if (m_server == false && length == m_rlen && m_rlen == sizeof(m_response))
	{
		qsc_memutils_copy(output, m_response, length);

		if (m_mode == 2U)
		{
			output[SATP_HEADER_SIZE] ^= 1U;
		}
		else if (m_mode == 3U)
		{
			return length - 1U;
		}

		return length;
	}

	return 0U;
}

/*! \brief Exchange authenticated records in one direction.
 * \param tx Established send state.
 * \param rx Matching receive state.
 * \param value Disposable message byte.
 * \return True on full plaintext round trip.
 */
static bool exchange_record(satp_connection_state* tx, satp_connection_state* rx, uint8_t value)
{
	uint8_t body[1U + SATP_MACTAG_SIZE] = { 0U };
	uint8_t output[1U] = { 0U };
	satp_network_packet packet = { 0U };
	size_t length = 0U;

	packet.pmessage = body;

	return satp_encrypt_packet(tx, &value, 1U, &packet) == satp_error_none &&
		satp_decrypt_packet(rx, &packet, output, &length) == satp_error_none && length == 1U && output[0U] == value;
}

/*! \brief Execute one isolated v2 exchange and verify exact requested result.
 * \param token Disposable server entropy selection.
 * \param mode Transport or entropy fixture choice.
 * \param client_expected Expected client result.
 * \param server_expected Expected server result.
 * \param response Writable TEST_RESP-byte copy of response, if non-NULL.
 * \return True when expected transitions and cleanup hold.
 */
static bool run_exchange(uint8_t token, unsigned int mode, satp_errors client_expected, satp_errors server_expected, uint8_t* response)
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
	m_next = token;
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
		cerr = satp_kex_client_key_exchange(&cls, &cc);
		res = cerr == client_expected && m_serr == server_expected && m_entropy == 2U &&
			qsc_memutils_zeroed(cls.dk, SATP_DKEY_SIZE) &&
			qsc_memutils_zeroed(cls.hp, SATP_STOK_SIZE) && qsc_memutils_zeroed(m_sv.sdk, SATP_SKEY_SIZE);

		if (res == true && client_expected == satp_error_none)
		{
			res = cc.exflag == satp_flag_session_established && m_sc.exflag == satp_flag_session_established &&
				m_rlen == sizeof(m_response) && exchange_record(&cc, &m_sc, 0xA5U) && exchange_record(&m_sc, &cc, 0x5AU);
		}
		else
		{
			res = res && cc.exflag == satp_flag_none;

			if (server_expected != satp_error_none)
			{
				res = res && m_sc.exflag == satp_flag_none && m_rlen == 0U && qsc_memutils_zeroed(m_did, sizeof(m_did));
			}
		}

		if (res == false)
		{
			printf("client=%u expected=%u server=%u expected=%u entropy=%u response=%zu clientflag=%u serverflag=%u\n",
				(unsigned int)cerr, (unsigned int)client_expected, (unsigned int)m_serr, (unsigned int)server_expected,
				m_entropy, m_rlen, (unsigned int)cc.exflag, (unsigned int)m_sc.exflag);
		}
	}

	if (response != NULL)
	{
		qsc_memutils_copy(response, m_response, sizeof(m_response));
	}

	satp_connection_dispose(&cc);
	satp_connection_dispose(&m_sc);

	return res;
}

/*! \brief Verify a complete exchange and bidirectional records. \return True on success. */
static bool test_roundtrip(void)
{
	return run_exchange(0x41U, 0U, satp_error_none, satp_error_none, NULL);
}

/*! \brief Verify that different server contributions produce different protected confirmations. \return True on success. */
static bool test_server_freshness(void)
{
	uint8_t a[TEST_RESP] = { 0U };
	uint8_t b[TEST_RESP] = { 0U };

	return run_exchange(0x51U, 0U, satp_error_none, satp_error_none, a) &&
		run_exchange(0x61U, 0U, satp_error_none, satp_error_none, b) &&
		qsc_memutils_are_equal(a + SATP_HEADER_SIZE, b + SATP_HEADER_SIZE, SATP_STOK_SIZE) == false &&
		qsc_memutils_are_equal(a + SATP_HEADER_SIZE + SATP_STOK_SIZE, b + SATP_HEADER_SIZE + SATP_STOK_SIZE, SATP_HASH_SIZE + SATP_MACTAG_SIZE) == false;
}

/*! \brief Verify failure before the server publishes a response when entropy is unavailable. \return True on success. */
static bool test_server_entropy(void)
{
	return run_exchange(0x71U, 1U, satp_error_receive_failure, satp_error_random_failure, NULL);
}

/*! \brief Verify response token integrity. \return True when rejected. */
static bool test_token_integrity(void)
{
	return run_exchange(0x81U, 2U, satp_error_decryption_failure, satp_error_none, NULL);
}

/*! \brief Verify exact response size. \return True when incomplete response rejected. */
static bool test_incomplete_response(void)
{
	return run_exchange(0x91U, 3U, satp_error_receive_failure, satp_error_none, NULL);
}

/*! \brief Execute named regression groups sequentially. \return Zero on success. */
int main(void)
{
	unsigned int failures = 0U;

	printf("SATP v2 targeted exchange regression | %s\n", SATP_CONFIG_STRING);

	if (test_roundtrip() == true)
	{
		printf("[PASS] SATP-PA04-KX01 Bidirectional authenticated session\n");
	}
	else
	{
		printf("[FAIL] SATP-PA04-KX01 Bidirectional authenticated session\n");
		++failures;
	}

	if (test_server_freshness() == true)
	{
		printf("[PASS] SATP-PA04-KX02 Distinct server contributions\n");
	}
	else
	{
		printf("[FAIL] SATP-PA04-KX02 Distinct server contributions\n");
		++failures;
	}

	if (test_server_entropy() == true)
	{
		printf("[PASS] SATP-PA04-KX03 Server entropy failure\n");
	}
	else
	{
		printf("[FAIL] SATP-PA04-KX03 Server entropy failure\n");
		++failures;
	}

	if (test_token_integrity() == true)
	{
		printf("[PASS] SATP-PA04-KX04 Server token integrity\n");
	}
	else
	{
		printf("[FAIL] SATP-PA04-KX04 Server token integrity\n");
		++failures;
	}

	if (test_incomplete_response() == true)
	{
		printf("[PASS] SATP-PA04-KX05 Incomplete response\n");
	}
	else
	{
		printf("[FAIL] SATP-PA04-KX05 Incomplete response\n");
		++failures;
	}

	printf("Summary: %u passed, %u failed\n", 5U - failures, failures);

	return failures == 0U ? 0 : 1;
}
