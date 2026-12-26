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


/*! \file fault.c
 * \brief Isolation-only failure injection at native SATP dependency boundaries.
 */
#include "satp.h"
#include "kex.h"
#include "connections.h"
#include "acp.h"
#include "async.h"
#include "memutils.h"
#include "socketbase.h"
#include "timestamp.h"
#include <stdio.h>

/*! \brief Test-only pool allocation failure stage: 0 normal, 1 mutex, 2 aligned, 3 ordinary. */
static unsigned int m_poolfault;
/*! \brief Test-only exchange fault stage: 0 normal, 1 short send, 2 short receive, 3 entropy. */
static unsigned int m_iofault;

/*! \brief Real pinned QSC mutex creation; returns owned mutex or NULL. */
qsc_mutex __real_qsc_async_mutex_create(void);
/*! \brief Return NULL for the selected mutex failure, otherwise delegate. */
qsc_mutex __wrap_qsc_async_mutex_create(void)
{
	if (m_poolfault == 1U)
	{
		return NULL;
	}

	return __real_qsc_async_mutex_create();
}

/*! \brief Real QSC aligned allocation. \param align Alignment bytes. \param length Allocation bytes. \return Owned allocation or NULL. */
void* __real_qsc_memutils_aligned_alloc(int32_t align, size_t length);
/*! \brief Inject aligned allocation failure. \param align Alignment bytes. \param length Allocation bytes. \return Owned allocation or NULL. */
void* __wrap_qsc_memutils_aligned_alloc(int32_t align, size_t length)
{
	if (m_poolfault == 2U)
	{
		return NULL;
	}

	return __real_qsc_memutils_aligned_alloc(align, length);
}

/*! \brief Real QSC ordinary allocation. \param length Requested bytes. \return Owned allocation or NULL. */
void* __real_qsc_memutils_malloc(size_t length);
/*! \brief Inject ordinary allocation failure. \param length Requested bytes. \return Owned allocation or NULL. */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	if (m_poolfault == 3U)
	{
		return NULL;
	}

	return __real_qsc_memutils_malloc(length);
}

/*! \brief Real entropy provider. \param output Writable length-byte buffer. \param length Requested bytes. \return True on success. */
bool __real_qsc_acp_generate(uint8_t* output, size_t length);
/*! \brief Inject entropy failure. \param output Writable length-byte buffer. \param length Requested bytes. \return True on success. */
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	if (m_iofault == 3U)
	{
		return false;
	}

	return __real_qsc_acp_generate(output, length);
}

/*! \brief Real send-all API. \param sock Borrowed socket. \param input Readable input. \param length Input bytes. \param flag Send flag. \return Sent bytes. */
size_t __real_qsc_socket_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag);
/*! \brief Simulate truncated send or successful dummy transport. \param sock Borrowed socket. \param input Readable input. \param length Input bytes. \param flag Send flag. \return Simulated or actual sent bytes. */
size_t __wrap_qsc_socket_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag)
{
	if (m_iofault == 1U)
	{
		return length > 0U ? length - 1U : 0U;
	}
	else if (m_iofault == 2U)
	{
		return length;
	}

	return __real_qsc_socket_send_all(sock, input, length, flag);
}

/*! \brief Real receive-all API. \param sock Borrowed socket. \param output Writable output. \param length Capacity. \param flag Receive flag. \return Received bytes. */
size_t __real_qsc_socket_receive_all(const qsc_socket* sock, uint8_t* output, size_t length, qsc_socket_receive_flags flag);
/*! \brief Simulate truncated receive without real network I/O. \param sock Borrowed socket. \param output Writable output. \param length Capacity. \param flag Receive flag. \return Simulated or actual received bytes. */
size_t __wrap_qsc_socket_receive_all(const qsc_socket* sock, uint8_t* output, size_t length, qsc_socket_receive_flags flag)
{
	if (m_iofault == 2U)
	{
		qsc_memutils_clear(output, length);
		return length > 0U ? length - 1U : 0U;
	}

	return __real_qsc_socket_receive_all(sock, output, length, flag);
}

/*! \brief Fail pool construction and verify successful retry and cleanup.
 * \param stage Selected dependency failure.
 * \return True when no partial pool survived and retry succeeded.
 */
static bool satppa_pool_retry(unsigned int stage)
{
	bool result;

	m_poolfault = stage;
	result = satp_connections_initialize(2U) == false && satp_connections_size() == 0U;
	m_poolfault = 0U;
	satp_connections_dispose();

	if (satp_connections_initialize(2U) == true)
	{
		result = result && satp_connections_size() == 2U && satp_connections_available() == 2U;
		satp_connections_dispose();
		result = result && satp_connections_size() == 0U;
	}
	else
	{
		result = false;
	}

	return result;
}

/*! \brief Test failed mutex creation. \return True on failure rejection and recovery. */
static bool satppa_mutex_failure(void)
{
	return satppa_pool_retry(1U);
}

/*! \brief Test failed aligned allocation. \return True on failure rejection and recovery. */
static bool satppa_aligned_failure(void)
{
	return satppa_pool_retry(2U);
}

/*! \brief Test failed activity-array allocation. \return True on failure rejection and recovery. */
static bool satppa_malloc_failure(void)
{
	return satppa_pool_retry(3U);
}

/*! \brief Exercise actual client exchange through injected I/O or entropy failure.
 * \param stage Fault stage.
 * \param expected Exact expected error.
 * \return True on terminal failure and temporary key erasure.
 */
static bool satppa_exchange_failure(unsigned int stage, satp_errors expected)
{
	satp_kex_client_state cls = { 0U };
	satp_connection_state cns = { 0U };
	satp_errors result;
	bool success;

	cls.expiration = qsc_timestamp_epochtime_seconds() + 3600U;
	cls.dk[0U] = 0x11U;
	cls.kid[0U] = 0x22U;
	cls.stc[0U] = 0x33U;
	cns.target.connection = QSC_UNINITIALIZED_SOCKET;
	m_iofault = stage;
	result = satp_kex_client_key_exchange(&cls, &cns);
	m_iofault = 0U;
	success = result == expected && cns.exflag != satp_flag_session_established &&
		cns.rxseq == 0U && qsc_memutils_zeroed(&cls, sizeof(cls)) == true &&
		cns.txseq == (stage == 2U ? 1U : 0U);
	satp_connection_dispose(&cns);

	return success;
}

/*! \brief Test short handshake send. \return True on exact terminal failure. */
static bool satppa_send_failure(void)
{
	return satppa_exchange_failure(1U, satp_error_transmit_failure);
}

/*! \brief Test short handshake receive. \return True on exact terminal failure. */
static bool satppa_receive_failure(void)
{
	return satppa_exchange_failure(2U, satp_error_receive_failure);
}

/*! \brief Test failure to acquire a fresh client nonce. \return True on exact terminal failure. */
static bool satppa_nonce_failure(void)
{
	return satppa_exchange_failure(3U, satp_error_random_failure);
}

/*! \brief Execute the six named fault scenarios sequentially. \return Zero when all pass. */
int main(void)
{
	unsigned int failures = 0U;

	printf("SATP fault boundary assurance | %s\n", SATP_CONFIG_STRING);

	if (satppa_mutex_failure() == true)
	{
		printf("[PASS] SATP-PA-FT01 mutex creation failure and pool retry\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-FT01 mutex failure/retry or pool state invalid\n");
		++failures;
	}

	if (satppa_aligned_failure() == true)
	{
		printf("[PASS] SATP-PA-FT02 aligned allocation failure and pool retry\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-FT02 aligned allocation failure/retry or pool state invalid\n");
		++failures;
	}

	if (satppa_malloc_failure() == true)
	{
		printf("[PASS] SATP-PA-FT03 activity-array allocation failure and pool retry\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-FT03 activity-array allocation failure/retry or pool state invalid\n");
		++failures;
	}

	if (satppa_send_failure() == true)
	{
		printf("[PASS] SATP-PA-FT04 short exchange send rejected\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-FT04 incorrect error, sequence, session flag or temporary key erasure\n");
		++failures;
	}

	if (satppa_receive_failure() == true)
	{
		printf("[PASS] SATP-PA-FT05 short exchange receive rejected\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-FT05 incorrect error, sequence, session flag or temporary key erasure\n");
		++failures;
	}

	if (satppa_nonce_failure() == true)
	{
		printf("[PASS] SATP-PA-FT06 exchange entropy failure rejected\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-FT06 incorrect entropy error, sequence, session flag or temporary key erasure\n");
		++failures;
	}

	printf("SATP fault summary: %u/6 passed\n", 6U - failures);

	return failures == 0U ? 0 : 1;
}
