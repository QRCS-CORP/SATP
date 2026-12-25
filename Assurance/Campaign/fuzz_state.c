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

/*! \file fuzz_state.c
 * \brief Stateful record authentication and release contract under fuzzed mutations.
 * \details Test-only independent synthetic directional states; no network or production credentials.
 */
#include "satp.h"
#include "satpcipher.h"
#include "memutils.h"
#include "intutils.h"
#include <stdlib.h>

/*! \brief Set deterministic matching synthetic directional cipher states.
 * \param tx Writable exclusively owned sending connection.
 * \param rx Writable exclusively owned receiving connection.
 */
static void satppa_fuzz_initialize(satp_connection_state* tx, satp_connection_state* rx)
{
	uint8_t key[SATP_SKEY_SIZE] = { 0xA1U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0xB2U };
	satp_cipher_keyparams kp = { 0U };

	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	kp.noncelen = sizeof(nonce);
#endif
	satp_cipher_initialize(&tx->txcpr, &kp, true);
	satp_cipher_initialize(&rx->rxcpr, &kp, false);
	tx->exflag = satp_flag_session_established;
	rx->exflag = satp_flag_session_established;
	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));
}

/*! \brief Exercise real SATP encrypt/decrypt state across bounded valid and altered records.
 * \param data Borrowed arbitrary fuzzer data.
 * \param size Readable input length.
 * \return Zero unless an invariant violation aborts the fixture.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t frame[SATP_MESSAGE_MAX] = { 0U };
	uint8_t output[SATP_PLAINTEXT_MAX] = { 0U };
	satp_connection_state tx = { 0U };
	satp_connection_state rx = { 0U };
	satp_network_packet pkt = { 0U };
	size_t length;
	size_t returned;
	satp_errors status;

	if (data == NULL || size < 3U)
	{
		return 0;
	}

	length = 1U + ((size - 2U - 1U) % SATP_PLAINTEXT_MAX);
	satppa_fuzz_initialize(&tx, &rx);
	pkt.pmessage = frame;

	if (satp_encrypt_packet(&tx, data + 2U, length, &pkt) != satp_error_none)
	{
		abort();
	}

	if ((data[0U] & 3U) == 1U)
	{
		frame[(size_t)data[1U] % pkt.msglen] ^= 1U;
	}
	else if ((data[0U] & 3U) == 2U)
	{
		pkt.sequence += 1U;
	}
	else if ((data[0U] & 3U) == 3U)
	{
		pkt.utctime = 0U;
	}

	returned = SIZE_MAX;
	status = satp_decrypt_packet(&rx, &pkt, output, &returned);

	if ((data[0U] & 3U) == 0U)
	{
		if (status != satp_error_none || returned != length || rx.rxseq != 1U ||
			qsc_intutils_verify(data + 2U, output, length) != 0)
		{
			abort();
		}

		returned = SIZE_MAX;

		if (satp_decrypt_packet(&rx, &pkt, output, &returned) == satp_error_none || returned != 0U || rx.rxseq != 1U)
		{
			abort();
		}
	}
	else if (status == satp_error_none || returned != 0U || rx.rxseq != 0U)
	{
		abort();
	}

	satp_cipher_dispose(&tx.txcpr);
	satp_cipher_dispose(&rx.rxcpr);
	return 0;
}
