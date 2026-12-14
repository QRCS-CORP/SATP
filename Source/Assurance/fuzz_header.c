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

/*! \file fuzz_header.c
 * \brief Optional libFuzzer entrypoint for bounded SATP frame and header decoding.
 * \details Fuzzes only length-checked header inputs, never a live listener or secret state.
 */
#include "satp.h"
#include "memutils.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

/*! \brief Decode and round-trip arbitrary complete SATP headers.
 * \param data Borrowed untrusted libFuzzer input bytes.
 * \param size Available byte count in data.
 * \return Zero after exercising the parser and public validator.
 * \warning This entrypoint does not treat an arbitrary payload length as a readable body.
 */
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	uint8_t serialized[SATP_HEADER_SIZE] = { 0U };
	uint8_t body[4096U] = { 0U };
	uint8_t roundtrip[SATP_HEADER_SIZE + sizeof(body)] = { 0U };
	satp_network_packet packet = { 0U };
	satp_network_packet decoded = { 0U };
	satp_errors status;
	size_t written;

	if (data != NULL && size >= SATP_HEADER_SIZE)
	{
		packet.pmessage = body;
		satp_packet_header_deserialize(data, &packet);
		satp_packet_header_serialize(&packet, serialized);

		if (qsc_memutils_are_equal(data, serialized, SATP_HEADER_SIZE) == false)
		{
			abort();
		}

		if (size > SATP_HEADER_SIZE)
		{
			body[0U] = data[SATP_HEADER_SIZE];
		}

		status = satp_packet_header_validate(&packet, satp_flag_encrypted_message, packet.sequence, packet.msglen);
		(void)status;

		/* Exercise capacity-checked complete frames without creating an untrusted body pointer. */
		if (size <= sizeof(roundtrip))
		{
			decoded.pmessage = body;

			if (satp_stream_to_packet_checked(data, size, &decoded, sizeof(body)) == true)
			{
				written = 0U;

				if (satp_packet_to_stream_checked(&decoded, roundtrip, sizeof(roundtrip), &written) == false ||
					written != size || qsc_memutils_are_equal(data, roundtrip, written) == false)
				{
					abort();
				}
			}
		}
	}

	return 0;
}
