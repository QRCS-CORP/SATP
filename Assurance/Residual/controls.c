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

/*! \file controls.c
 * \brief Synthetic hosted controls, never linked into a SATP binary.
 */
#if defined(RES_CODEQL)
/*! \brief Intentional redundant comparison for cpp/unsigned-comparison-zero.
 * \param value Arbitrary unsigned test value. \return Always true in this synthetic fixture.
 */
int residual_unsigned_control(unsigned int value)
{
	return value >= 0U;
}
#else
#include <pthread.h>
#include <stdio.h>

/*! \brief Shared synthetic counter, accessed under the mutex until join. */
static unsigned int m_count;
/*! \brief Process-lifetime lock for the synchronized control. */
static pthread_mutex_t m_lock = PTHREAD_MUTEX_INITIALIZER;

/*! \brief Update one protected value. \param arg Unused. \return NULL on success or a failure marker. */
static void* synchronized_increment(void* arg)
{
	(void)arg;

	if (pthread_mutex_lock(&m_lock) != 0)
	{
		return &m_count;
	}

	++m_count;

	if (pthread_mutex_unlock(&m_lock) != 0)
	{
		return &m_count;
	}

	return NULL;
}

/*! \brief Check synchronization or the independent LLVM source-line control.
 * \param argc Argument count, one on the prescribed path. \param argv Unused arguments.
 * \return Zero only on success.
 */
int main(int argc, char** argv)
{
	pthread_t worker;
	void* result = NULL;
	void* local;

	(void)argv;

	if (argc != 1)
	{
		return 11; /* MUST_BE_UNCOVERED */
	}

	if (pthread_create(&worker, NULL, &synchronized_increment, NULL) != 0)
	{
		return 12;
	}

	local = synchronized_increment(NULL);

	if (pthread_join(worker, &result) != 0 || local != NULL || result != NULL || m_count != 2U)
	{
		return 13;
	}

	puts("PASS synchronized counter"); /* MUST_BE_COVERED */
	return 0;
}
#endif
