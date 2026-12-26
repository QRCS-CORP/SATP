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


/*! \file timing.c
 * \brief Dudect over actual native SATP leaf derivation with secret-key classes.
 * \details Fixed public KID and length, constant versus randomized synthetic branch key.
 * Only empirical leakage assessment; no claim of proof or primitive recertification.
 */
#include "satp.h"
#include "memutils.h"
#include <stdio.h>
#include <stdlib.h>
/*! \brief Instantiate the pinned third-party dudect implementation in this translation unit. */
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

/*! \brief Prepare independently labeled, equal-length synthetic secret-key inputs.
 * \param config Borrowed measurement configuration.
 * \param input Writable input chunks.
 * \param classes Writable class labels.
 */
void prepare_inputs(dudect_config_t* config, uint8_t* input, uint8_t* classes)
{
	for (size_t i = 0U; i < config->number_measurements; ++i)
	{
		uint8_t* key = input + i * config->chunk_size;

		classes[i] = randombit();
		randombytes(key, config->chunk_size);

		if (classes[i] == 0U)
		{
			qsc_memutils_clear(key, config->chunk_size);
			key[0U] = 0xA1U;
		}
	}
}

/*! \brief Derive a leaf through the production SATP branch-key interface.
 * \param data Readable SATP_SKEY_SIZE synthetic key.
 * \return A consumed derived byte; abort on unexpected rejection.
 */
uint8_t do_one_computation(uint8_t* data)
{
	uint8_t kid[SATP_KID_SIZE] = { 0x42U };
	uint8_t leaf[SATP_DKEY_SIZE] = { 0U };
	uint8_t value;

	if (satp_extract_device_key(leaf, data, kid) == false)
	{
		abort();
	}

	value = leaf[0U];
	qsc_memutils_secure_erase(leaf, sizeof(leaf));

	return value;
}

/*! \brief Run a fixed measurement budget or terminate on detected leakage.
 * \return Zero when the sample floor is met and no threshold crossed; one otherwise.
 */
int main(void)
{
	dudect_ctx_t ctx = { 0U };
	dudect_config_t config = { .chunk_size = SATP_SKEY_SIZE, .number_measurements = 50000U };
	dudect_state_t status = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
	double count0;
	double count1;
	bool result;

	printf("SATP PA timing | fixed KID, secret branch key classes | 6 batches, first discarded\n");
	dudect_init(&ctx, &config);

	for (size_t i = 0U; i < 6U && status != DUDECT_LEAKAGE_FOUND; ++i)
	{
		status = dudect_main(&ctx);
	}

	count0 = ctx.ttest_ctxs[0U]->n[0U];
	count1 = ctx.ttest_ctxs[0U]->n[1U];
	result = status == DUDECT_NO_LEAKAGE_EVIDENCE_YET && count0 >= 100000.0 && count1 >= 100000.0;
	printf("SATP-PA-TM01 class counts %.0f %.0f : %s\n", count0, count1,
		result == true ? "NO LEAKAGE EVIDENCE AT SELECTED THRESHOLD" : "LEAKAGE OR INSUFFICIENT SAMPLES");
	dudect_free(&ctx);

	return result == true ? 0 : 1;
}
