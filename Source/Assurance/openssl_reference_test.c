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

/*! \file openssl_reference_test.c
 * \brief Optional AES-256-GCM reference comparisons using independent OpenSSL EVP.
 * \details Only the test binary links OpenSSL; no SATP, SDK or QSC distribution gains a dependency.
 */
#include "aes.h"
#include "memutils.h"
#include <openssl/evp.h>
#include <stdio.h>

/*! \def SATPA_REF_MAX_MESSAGE
 * \brief Largest public-message test fixture in this isolated reference comparison.
 */
#define SATPA_REF_MAX_MESSAGE 4096U

/*! \brief Compare one QSC AES-GCM transform with the independent OpenSSL EVP implementation.
 * \param length Public plaintext size, at most SATPA_REF_MAX_MESSAGE.
 * \return True when the entire ciphertext and authentication tag are identical.
 * \note Uses deterministic PUBLIC synthetic key, IV, AAD and plaintext; not production secrets.
 */
static bool satpa_reference_compare(size_t length)
{
	qsc_aes_gcm256_state state = { 0U };
	uint8_t key[QSC_AES256_KEY_SIZE] = { 0U };
	uint8_t iv[16U] = { 0U };
	uint8_t aad[21U] = { 0U };
	uint8_t plaintext[SATPA_REF_MAX_MESSAGE] = { 0U };
	uint8_t qsc_output[SATPA_REF_MAX_MESSAGE + QSC_GCM256_MAC_SIZE] = { 0U };
	uint8_t openssl_output[SATPA_REF_MAX_MESSAGE + QSC_GCM256_MAC_SIZE] = { 0U };
	qsc_aes_keyparams params = { 0U };
	EVP_CIPHER_CTX* ctx;
	int part;
	int final;
	bool result;

	result = length <= SATPA_REF_MAX_MESSAGE;
	ctx = NULL;

	for (size_t i = 0U; i < sizeof(key); ++i)
	{
		key[i] = (uint8_t)(i + 1U);
	}

	for (size_t i = 0U; i < sizeof(iv); ++i)
	{
		iv[i] = (uint8_t)(i + 17U);
	}

	for (size_t i = 0U; i < sizeof(aad); ++i)
	{
		aad[i] = (uint8_t)(i ^ 0x55U);
	}

	for (size_t i = 0U; i < sizeof(plaintext); ++i)
	{
		plaintext[i] = (uint8_t)(i ^ 0x96U);
	}

	if (result == true)
	{
		params.key = key;
		params.keylen = sizeof(key);
		params.nonce = iv;
		params.noncelen = sizeof(iv);
		qsc_aes_gcm256_initialize(&state, &params, true);
		qsc_aes_gcm256_set_associated(&state, aad, sizeof(aad));
		result = qsc_aes_gcm256_transform(&state, qsc_output, plaintext, length);
		qsc_aes_gcm256_dispose(&state);
	}

	if (result == true)
	{
		ctx = EVP_CIPHER_CTX_new();
		result = ctx != NULL;
	}

	if (result == true)
	{
		part = 0;
		result = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
			EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)sizeof(iv), NULL) == 1 &&
			EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
			EVP_EncryptUpdate(ctx, NULL, &part, aad, (int)sizeof(aad)) == 1;
	}

	if (result == true && length != 0U)
	{
		part = 0;
		result = EVP_EncryptUpdate(ctx, openssl_output, &part, plaintext, (int)length) == 1 &&
			(size_t)part == length;
	}

	if (result == true)
	{
		final = 0;
		result = EVP_EncryptFinal_ex(ctx, openssl_output + length, &final) == 1 && final == 0 &&
			EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, QSC_GCM256_MAC_SIZE,
				openssl_output + length) == 1;
	}

	if (result == true)
	{
		result = qsc_memutils_are_equal(openssl_output, qsc_output,
			length + QSC_GCM256_MAC_SIZE);
	}

	if (ctx != NULL)
	{
		EVP_CIPHER_CTX_free(ctx);
	}

	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(iv, sizeof(iv));
	qsc_memutils_secure_erase(plaintext, sizeof(plaintext));
	qsc_memutils_secure_erase(qsc_output, sizeof(qsc_output));
	qsc_memutils_secure_erase(openssl_output, sizeof(openssl_output));
	return result;
}

/*! \brief Confirm one-byte AES-256-GCM ciphertext and AAD-tag parity.
 * \return True when both independent libraries agree.
 */
static bool satpa_reference_short(void)
{
	return satpa_reference_compare(1U);
}

/*! \brief Confirm partial-block AES-256-GCM ciphertext and AAD-tag parity.
 * \return True when both independent libraries agree.
 */
static bool satpa_reference_partial(void)
{
	return satpa_reference_compare(31U);
}

/*! \brief Confirm multi-block AES-256-GCM ciphertext and AAD-tag parity.
 * \return True when both independent libraries agree.
 */
static bool satpa_reference_long(void)
{
	return satpa_reference_compare(SATPA_REF_MAX_MESSAGE);
}

/*! \brief Run named independent AES-256-GCM reference tests in direct sequence.
 * \return Zero only when each reference test passes.
 */
int main(void)
{
	uint32_t passed;
	uint32_t failed;
	bool result;

	passed = 0U;
	failed = 0U;
	printf("SATP-11R OpenSSL-independent AES-GCM reference comparisons\n");

	result = satpa_reference_short();
	printf("[%s] SATP11R-REF-01: one-byte reference agreement\n", result ? "PASS" : "FAIL");
	passed += result ? 1U : 0U;
	failed += result ? 0U : 1U;

	result = satpa_reference_partial();
	printf("[%s] SATP11R-REF-02: partial-block reference agreement\n", result ? "PASS" : "FAIL");
	passed += result ? 1U : 0U;
	failed += result ? 0U : 1U;

	result = satpa_reference_long();
	printf("[%s] SATP11R-REF-03: multiblock reference agreement\n", result ? "PASS" : "FAIL");
	passed += result ? 1U : 0U;
	failed += result ? 0U : 1U;

	printf("SATP-11R reference summary: %u passed, %u failed\n", (unsigned int)passed, (unsigned int)failed);
	return failed == 0U ? 0 : 1;
}
