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


/*! \file binary_init.c
 * \brief Freestanding ELF32 relational fixture for actual AES directional-state installation and disposal.
 * \details SATP and QSC source are unmodified; only the scalar libc memcpy boundary is modeled.
 * This constrained binary is not a proof of x64/ARM64 release binaries or AES encryption internals.
 */
#include "satp.h"
#include "satpcipher.h"

/*! \brief Relational engine symbolizes all synthetic key and nonce bytes. */
uint8_t secret[SATP_SKEY_SIZE + SATP_NONCE_SIZE] = { 0U };
/*! \brief Public-address directional state; secret contents are not declassified. */
static satp_cipher_state m_state;

/*! \brief Test-only fixed-length scalar model for libc memcpy; non-overlapping buffers.
 * \param output Writable destination.
 * \param input Readable non-overlapping source.
 * \param length Public byte count.
 * \return Destination pointer.
 */
void* memcpy(void* output, const void* input, size_t length)
{
	for (size_t i = 0U; i < length; ++i)
	{
		((uint8_t*)output)[i] = ((const uint8_t*)input)[i];
	}

	return output;
}

/*! \brief Relational engine stops at entry to this public terminal symbol; no return. */
__attribute__((noinline, noreturn)) void finish(void)
{
	for (;;)
	{
		__asm__ volatile("" ::: "memory");
	}
}

/*! \brief ELF32 analysis entry point; installs and erases the actual SATP AES state. */
__attribute__((noreturn)) void _start(void)
{
	satp_cipher_keyparams params = { 0U };

	params.key = secret;
	params.keylen = SATP_SKEY_SIZE;
	params.nonce = secret + SATP_SKEY_SIZE;
	params.noncelen = SATP_NONCE_SIZE;
	satp_cipher_initialize(&m_state, &params, true);
	satp_cipher_dispose(&m_state);
	finish();
}
