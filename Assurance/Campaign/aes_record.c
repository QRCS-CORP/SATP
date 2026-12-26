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


/*! \file aes_record.c
 * \brief Independent OpenSSL AES-GCM reference for SATP's actual record composition.
 * \details Independent nonce, little-endian header and AAD construction, not a full independent SATP endpoint.
 */
#include "satp.h"
#include "satpcipher.h"
#include "intutils.h"
#include <openssl/evp.h>
#include <stdio.h>

/*! \brief Produce one authenticated record through independent OpenSSL EVP.
 * \param key Readable 32-byte key.
 * \param base Readable 16-byte base nonce.
 * \param header Readable 21-byte literal SATP header.
 * \param text Readable three-byte message.
 * \param output Writable 19-byte ciphertext and tag.
 * \return True on successful independent reference encryption.
 */
static bool satppa_reference(const uint8_t* key, const uint8_t* base, const uint8_t* header, const uint8_t* text, uint8_t* output)
{
	uint8_t nonce[16U];
	EVP_CIPHER_CTX* ctx;
	int part = 0;
	int final = 0;
	bool result = false;

	for (size_t i = 0U; i < sizeof(nonce); ++i)
	{
		nonce[i] = base[i];
	}

	for (size_t i = 0U; i < 8U; ++i)
	{
		nonce[8U + i] ^= header[5U + i];
	}

	ctx = EVP_CIPHER_CTX_new();

	if (ctx != NULL)
	{
		result = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
			EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)sizeof(nonce), NULL) == 1 &&
			EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
			EVP_EncryptUpdate(ctx, NULL, &part, header, 21) == 1 &&
			EVP_EncryptUpdate(ctx, output, &part, text, 3) == 1 && part == 3 &&
			EVP_EncryptFinal_ex(ctx, output + 3U, &final) == 1 && final == 0 &&
			EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, output + 3U) == 1;
		EVP_CIPHER_CTX_free(ctx);
	}

	return result;
}

/*! \brief Exercise the actual SATP AES directional record state for two distinct sequence values.
 * \return True on independent ciphertext/tag equivalence, inbound reference acceptance and replay rejection.
 */
static bool satppa_aes_sequence(void)
{
	const uint8_t key[32U] = { 0xA5U, 0x5AU };
	uint8_t nonce[16U] = { 0xC3U, 0x3CU };
	const uint8_t text[3U] = { 0xFD, 0U, 0x23U };
	uint8_t header[21U] = { 4U, 19U, 0U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x12U };
	uint8_t expected[19U] = { 0U };
	uint8_t actual[19U] = { 0U };
	uint8_t received[3U] = { 0U };
	satp_cipher_keyparams params = { 0U };
	satp_cipher_state send = { 0U };
	satp_cipher_state recv = { 0U };
	bool result;

	params.key = key;
	params.keylen = sizeof(key);
	params.nonce = nonce;
	params.noncelen = sizeof(nonce);
	satp_cipher_initialize(&send, &params, true);
	satp_cipher_initialize(&recv, &params, false);
	result = satppa_reference(key, nonce, header, text, expected) == true &&
		satp_cipher_record_transform(&send, actual, text, sizeof(text), header) == true &&
		qsc_intutils_verify(actual, expected, sizeof(actual)) == 0 &&
		satp_cipher_record_transform(&recv, received, expected, sizeof(text), header) == true &&
		qsc_intutils_verify(received, text, sizeof(text)) == 0;
	header[5U] = 2U;
	result = result && satppa_reference(key, nonce, header, text, expected) == true &&
		satp_cipher_record_transform(&send, actual, text, sizeof(text), header) == true &&
		qsc_intutils_verify(actual, expected, sizeof(actual)) == 0 &&
		satp_cipher_record_transform(&recv, received, expected, sizeof(text), header) == true &&
		qsc_intutils_verify(received, text, sizeof(text)) == 0 &&
		satp_cipher_record_transform(&send, actual, text, sizeof(text), header) == false;
	header[13U] ^= 1U;
	result = result && satp_cipher_record_transform(&recv, received, expected, sizeof(text), header) == false;
	satp_cipher_dispose(&send);
	satp_cipher_dispose(&recv);

	return result;
}

/*! \brief Report the independent record composition scenario. \return Zero when accepted. */
int main(void)
{
	printf("SATP independent AES-GCM record composition | %s\n", SATP_CONFIG_STRING);

	if (satppa_aes_sequence() == true)
	{
		printf("[PASS] SATP-PA-IO01 independent AES nonce, AAD, ciphertext/tag, receive, duplicate transmit and altered AAD\n");
		return 0;
	}

	printf("[FAIL] SATP-PA-IO01 reference record comparison or rejection invariant failed\n");
	return 1;
}
