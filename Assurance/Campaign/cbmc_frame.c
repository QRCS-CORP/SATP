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


/*! \file cbmc_frame.c
 * \brief Bounded proof obligation over the actual checked SATP frame decoder.
 * \details The frame body is bounded to 32 bytes; metadata length remains arbitrary.
 * Uses SATP production parsing and the pinned QSC utility functions.
 */
#include "satp.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>

/*! \brief CBMC nondeterministic byte source. */
extern uint8_t nondet_uint8_t(void);

/*! \brief CBMC nondeterministic size source. */
extern size_t nondet_size_t(void);

/*! \brief Verify successful decoding, exact framing, and failure nonmutation.
 * \return Zero after assertions.
 */
int main(void)
{
	uint8_t wire[SATP_HEADER_SIZE + 32U];
	uint8_t body[32U];
	satp_network_packet packet = { 0U };
	size_t length = nondet_size_t();
	size_t capacity = nondet_size_t();
	uint32_t declared;
	bool accepted;

	__CPROVER_assume(length <= sizeof(wire));
	__CPROVER_assume(capacity <= sizeof(body));

	for (size_t i = 0U; i < sizeof(wire); ++i)
	{
		wire[i] = nondet_uint8_t();
	}

	for (size_t i = 0U; i < sizeof(body); ++i)
	{
		body[i] = 0xA5U;
	}

	packet.flag = 0xA5U;
	packet.msglen = 0xA5U;
	packet.sequence = 0xA5U;
	packet.utctime = 0xA5U;
	packet.pmessage = body;
	declared = (uint32_t)wire[1U] | ((uint32_t)wire[2U] << 8U) |
		((uint32_t)wire[3U] << 16U) | ((uint32_t)wire[4U] << 24U);
	accepted = satp_stream_to_packet_checked(wire, length, &packet, capacity);

	assert(accepted == (length >= SATP_HEADER_SIZE && declared <= SATP_MESSAGE_MAX &&
		length - SATP_HEADER_SIZE == (size_t)declared && capacity >= (size_t)declared));
	assert(packet.pmessage == body);

	if (accepted == true)
	{
		assert(packet.flag == wire[0U]);
		assert(packet.msglen == declared);

		for (size_t i = 0U; i < (size_t)declared; ++i)
		{
			assert(body[i] == wire[SATP_HEADER_SIZE + i]);
		}

		for (size_t i = (size_t)declared; i < sizeof(body); ++i)
		{
			assert(body[i] == 0xA5U);
		}
	}
	else
	{
		assert(packet.flag == 0xA5U && packet.msglen == 0xA5U);
		assert(packet.sequence == 0xA5U && packet.utctime == 0xA5U);

		for (size_t i = 0U; i < sizeof(body); ++i)
		{
			assert(body[i] == 0xA5U);
		}
	}

	return 0;
}
