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

/*! \file rcs_reference_test.c
 * \brief Compare RCS-256 against the frozen vectors embedded in the pinned QSC self-test source.
 * \details This is source-pinned reference evidence, not an independent cryptographic implementation.
 */
#include "rcs.h"
#include "sha3.h"
#include "consoleutils.h"
#include "memutils.h"
#include <stdio.h>

/*! \def SATPA_RCS_TEST_MAX
 * \brief Maximum public message length among the source-pinned reference vectors.
 */
#define SATPA_RCS_TEST_MAX 4096U

/*! \brief Initialize a deterministic public byte pattern matching the source reference fixture.
 * \param output Writable public byte array.
 * \param length Size of the array in bytes.
 * \param index Frozen vector index.
 * \param salt Frozen vector pattern salt.
 */
static void satpa_rcs_pattern(uint8_t* output, size_t length, size_t index, uint8_t salt)
{
	for (size_t i = 0U; i < length; ++i)
	{
		output[i] = (uint8_t)(i * 29U + index * 17U + (size_t)salt);
	}
}

/*! \brief Compare a public output digest with a frozen SHA3-256 value.
 * \param output Public ciphertext plus tag.
 * \param length Number of output bytes.
 * \param expected_hex Exactly 64 ASCII hexadecimal digits.
 * \return True if the computed digest equals the pinned reference bytes.
 */
static bool satpa_rcs_digest_matches(const uint8_t* output, size_t length, const char* expected_hex)
{
	uint8_t computed[QSC_SHA3_256_HASH_SIZE] = { 0U };
	uint8_t expected[QSC_SHA3_256_HASH_SIZE] = { 0U };
	bool result;

	qsc_consoleutils_hex_to_bin(expected_hex, expected, sizeof(expected));
	qsc_sha3_compute256(computed, output, length);
	result = qsc_memutils_are_equal(computed, expected, sizeof(expected));
	qsc_memutils_secure_erase(computed, sizeof(computed));
	return result;
}

/*! \brief Run one pinned RCS-256 chained ciphertext and nonce vector.
 * \param index Public vector index from the pinned QSC selftest.c.
 * \param length Public plaintext length in bytes (1 through SATPA_RCS_TEST_MAX).
 * \param first_hex Expected SHA3-256 of the first ciphertext and tag.
 * \param second_hex Expected SHA3-256 of the second ciphertext and tag.
 * \param nonce_hex Expected final public test nonce.
 * \return True if both output digests and final nonce match.
 */
static bool satpa_rcs_reference(size_t index, size_t length, const char* first_hex, const char* second_hex, const char* nonce_hex)
{
	uint8_t key[QSC_RCS256_KEY_SIZE] = { 0U };
	uint8_t nonce[QSC_RCS_NONCE_SIZE] = { 0U };
	uint8_t expected_nonce[QSC_RCS_NONCE_SIZE] = { 0U };
	uint8_t final_nonce[QSC_RCS_NONCE_SIZE] = { 0U };
	uint8_t aad[20U] = { 0U };
	uint8_t info[13U] = { 0U };
	uint8_t message[SATPA_RCS_TEST_MAX] = { 0U };
	uint8_t first[SATPA_RCS_TEST_MAX + QSC_RCS256_MAC_SIZE] = { 0U };
	uint8_t second[SATPA_RCS_TEST_MAX + QSC_RCS256_MAC_SIZE] = { 0U };
	qsc_rcs_keyparams kp = { 0U };
	qsc_rcs_state state = { 0U };
	bool result;

	result = length > 0U && length <= SATPA_RCS_TEST_MAX;

	if (result == true)
	{
		satpa_rcs_pattern(key, sizeof(key), index, 0x11U);
		satpa_rcs_pattern(nonce, sizeof(nonce), index, 0xF7U);
		satpa_rcs_pattern(message, length, index, 0x51U);
		satpa_rcs_pattern(aad, sizeof(aad), index, 0xA3U);
		satpa_rcs_pattern(info, sizeof(info), index, 0xC2U);
		qsc_consoleutils_hex_to_bin(nonce_hex, expected_nonce, sizeof(expected_nonce));
		kp.key = key;
		kp.keylen = sizeof(key);
		kp.nonce = nonce;
		kp.info = info;
		kp.infolen = sizeof(info);
		qsc_rcs_initialize(&state, &kp, true);
		qsc_rcs_set_associated(&state, aad, sizeof(aad));
		result = qsc_rcs_transform(&state, first, message, length);

		if (result == true)
		{
			result = satpa_rcs_digest_matches(first, length + QSC_RCS256_MAC_SIZE, first_hex);
		}

		if (result == true)
		{
			result = qsc_rcs_transform(&state, second, message, length);
		}

		if (result == true)
		{
			result = satpa_rcs_digest_matches(second, length + QSC_RCS256_MAC_SIZE, second_hex);
		}

		if (result == true)
		{
			qsc_rcs_store_nonce(&state, final_nonce);
			result = qsc_memutils_are_equal(final_nonce, expected_nonce, sizeof(final_nonce));
		}

		qsc_rcs_dispose(&state);
	}

	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));
	qsc_memutils_secure_erase(message, sizeof(message));
	qsc_memutils_secure_erase(first, sizeof(first));
	qsc_memutils_secure_erase(second, sizeof(second));
	return result;
}

/*! \brief Test the pinned one-byte RCS-256 ciphertext, tag, chaining and nonce vector.
 * \return True for exact reference agreement.
 */
static bool satpa_rcs_reference_one_byte(void)
{
#if defined(QSC_RCS_EXTENDED_ROUND_COUNTS)
	return satpa_rcs_reference(0U, 1U,
		"885f767dea155bfd4cc4b9dbc0fc3eadb1dda92047b61947f8667d4428f8f91a",
		"c9839031aad9f91ff6d85d922b9af7b988f8a4eadb58c30f78256b8230a50721",
		"f914314e6b88a5c2dffc193653708daac7e4011e3b587592afcce90623405d7a");
#else
	return satpa_rcs_reference(0U, 1U,
		"9b210536ff22b87655d12478d7aa2d972322c7ff82d2faf06c69168205f455aa",
		"71177276876e7bcc2d3c8d78167b2cc657aba4c46df8f17deb9e785be1ea28f9",
		"f914314e6b88a5c2dffc193653708daac7e4011e3b587592afcce90623405d7a");
#endif
}

/*! \brief Test the pinned 32-byte RCS-256 ciphertext, tag, chaining and nonce vector.
 * \return True for exact reference agreement.
 */
static bool satpa_rcs_reference_one_block(void)
{
#if defined(QSC_RCS_EXTENDED_ROUND_COUNTS)
	return satpa_rcs_reference(3U, 32U,
		"58ef2905c3c4986f34991bdc8cd3060fac3a61b496057505f106fe39a70a430d",
		"34ac60a5596631caf8c8d4ffea0753a6ac1a59850523f4d9d3c158dca92d67d8",
		"2c4764819ebbd8f5122f4c6986a3c0ddfa1734516e8ba8c5e2ff1c39567390ad");
#else
	return satpa_rcs_reference(3U, 32U,
		"5ed995e2da20cc5b26ccc0f7f7ff3effcce165b89a84db326c2f0996da0cca6a",
		"f166bc70843429440f9a7217c2a4b965fa867e7d21c68c878fff1e69dc64a1b3",
		"2c4764819ebbd8f5122f4c6986a3c0ddfa1734516e8ba8c5e2ff1c39567390ad");
#endif
}

/*! \brief Test the pinned 4096-byte RCS-256 ciphertext, tag, chaining and nonce vector.
 * \return True for exact reference agreement.
 */
static bool satpa_rcs_reference_long(void)
{
#if defined(QSC_RCS_EXTENDED_ROUND_COUNTS)
	return satpa_rcs_reference(9U, 4096U,
		"402449f63784b65f271b531d777e713388455d3314194aef538f8d5227461ee7",
		"204744f77d23455ac757395909b0d33b3b836196955d138d4889267fe7124399",
		"90aecae704213e5b7895b2cfec092643607d9ab7d4f10e2b4865829fbcd9f613");
#else
	return satpa_rcs_reference(9U, 4096U,
		"9bd198aed6a86b06f9520cff70786065a13b547c71d5fa4c001b8b9bea0f1d3e",
		"629fd69b4f4a735cfddf88b5e30ddc2c84068a0c9169f95cdbe402439fc4733e",
		"90aecae704213e5b7895b2cfec092643607d9ab7d4f10e2b4865829fbcd9f613");
#endif
}

/*! \brief Run the three named reference tests individually, with distinct diagnostics.
 * \return Zero if all tests pass; nonzero otherwise.
 */
int main(void)
{
	bool first;
	bool second;
	bool third;

	first = satpa_rcs_reference_one_byte();
	printf("[%s] SATP11S-RCS-01: one-byte fixed RCS vector\n", first ? "PASS" : "FAIL");
	second = satpa_rcs_reference_one_block();
	printf("[%s] SATP11S-RCS-02: one-block fixed RCS vector\n", second ? "PASS" : "FAIL");
	third = satpa_rcs_reference_long();
	printf("[%s] SATP11S-RCS-03: 4096-byte fixed RCS vector\n", third ? "PASS" : "FAIL");
	printf("SATP11S reference result: %d passed, %d failed\n", (int)first + (int)second + (int)third,
		3 - (int)first - (int)second - (int)third);
	return first && second && third ? 0 : 1;
}
