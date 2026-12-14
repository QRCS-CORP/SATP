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

/*! \file core_assurance.c
 * \brief Public SATP core-only bounded framing assurance tests.
 * \details These tests use disposable public data and the native SATP core, not the commercial SDK.
 */
#include "satp.h"
#include "memutils.h"
#include <stdio.h>

/*! \brief Verify the checked packet serializer and parser preserve an exact valid frame.
 * \return True if the decoded header and body match the input.
 * \note No secrets or external network connections are used.
 */
static bool satpa_test_exact_frame(void)
{
	uint8_t payload[5U] = { 1U, 2U, 0U, 4U, 5U };
	uint8_t wire[SATP_HEADER_SIZE + sizeof(payload)] = { 0U };
	uint8_t decoded_body[sizeof(payload)] = { 0U };
	satp_network_packet source = { 0U };
	satp_network_packet decoded = { 0U };
	size_t written = 0U;

	source.flag = (uint8_t)satp_flag_encrypted_message;
	source.msglen = (uint32_t)sizeof(payload);
	source.sequence = 23U;
	source.utctime = 1734222222ULL;
	source.pmessage = payload;
	decoded.pmessage = decoded_body;

	return satp_packet_to_stream_checked(&source, wire, sizeof(wire), &written) == true &&
		written == sizeof(wire) &&
		satp_stream_to_packet_checked(wire, written, &decoded, sizeof(decoded_body)) == true &&
		decoded.flag == source.flag && decoded.msglen == source.msglen &&
		decoded.sequence == source.sequence && decoded.utctime == source.utctime &&
		qsc_memutils_are_equal(payload, decoded_body, sizeof(payload)) == true;
}

/*! \brief Verify a short destination is rejected without writing the output.
 * \return True if both output and written count satisfy the checked contract.
 */
static bool satpa_test_destination_capacity(void)
{
	uint8_t body[4U] = { 2U, 3U, 4U, 5U };
	uint8_t output[SATP_HEADER_SIZE + sizeof(body)] = { 0U };
	satp_network_packet packet = { 0U };
	size_t written = 33U;

	packet.flag = (uint8_t)satp_flag_connect_request;
	packet.pmessage = body;
	packet.msglen = (uint32_t)sizeof(body);
	output[0U] = 0xA5U;

	return satp_packet_to_stream_checked(&packet, output, sizeof(output) - 1U, &written) == false &&
		written == 0U && output[0U] == 0xA5U;
}

/*! \brief Verify a truncated serialized input is rejected without changing packet state.
 * \return True if the output packet and storage remain unchanged.
 */
static bool satpa_test_truncated_input(void)
{
	uint8_t body[4U] = { 9U, 8U, 7U, 6U };
	uint8_t wire[SATP_HEADER_SIZE + sizeof(body)] = { 0U };
	uint8_t output_body[sizeof(body)] = { 0xAAU, 0xAAU, 0xAAU, 0xAAU };
	satp_network_packet source = { 0U };
	satp_network_packet decoded = { 0U };
	size_t written = 0U;

	source.flag = (uint8_t)satp_flag_authentication_request;
	source.msglen = (uint32_t)sizeof(body);
	source.pmessage = body;
	decoded.flag = (uint8_t)satp_flag_none;
	decoded.pmessage = output_body;

	if (satp_packet_to_stream_checked(&source, wire, sizeof(wire), &written) == false)
	{
		return false;
	}

	return satp_stream_to_packet_checked(wire, written - 1U, &decoded, sizeof(output_body)) == false &&
		decoded.msglen == 0U && decoded.flag == (uint8_t)satp_flag_none &&
		output_body[0U] == 0xAAU && output_body[3U] == 0xAAU;
}

/*! \brief Verify a short decoded-body capacity does not modify caller output.
 * \return True if the checked parser rejects the insufficient body capacity.
 */
static bool satpa_test_body_capacity(void)
{
	uint8_t body[4U] = { 1U, 3U, 5U, 7U };
	uint8_t wire[SATP_HEADER_SIZE + sizeof(body)] = { 0U };
	uint8_t output_body[sizeof(body)] = { 0x55U, 0x55U, 0x55U, 0x55U };
	satp_network_packet source = { 0U };
	satp_network_packet decoded = { 0U };
	size_t written = 0U;

	source.flag = (uint8_t)satp_flag_encrypted_message;
	source.msglen = (uint32_t)sizeof(body);
	source.pmessage = body;
	decoded.flag = (uint8_t)satp_flag_none;
	decoded.pmessage = output_body;

	if (satp_packet_to_stream_checked(&source, wire, sizeof(wire), &written) == false)
	{
		return false;
	}

	return satp_stream_to_packet_checked(wire, written, &decoded, sizeof(output_body) - 1U) == false &&
		decoded.msglen == 0U && decoded.flag == (uint8_t)satp_flag_none &&
		output_body[0U] == 0x55U && output_body[3U] == 0x55U;
}

/*! \brief Verify the public frame serializer rejects oversized encoded bodies.
 * \return True if oversized metadata is rejected without touching output.
 */
static bool satpa_test_oversized_frame(void)
{
	uint8_t body[1U] = { 9U };
	uint8_t output[SATP_HEADER_SIZE + 1U] = { 0U };
	satp_network_packet packet = { 0U };
	size_t written = 71U;

	packet.flag = (uint8_t)satp_flag_encrypted_message;
	packet.msglen = (uint32_t)(SATP_MESSAGE_MAX + 1U);
	packet.pmessage = body;
	output[0U] = 0x77U;

	return satp_packet_to_stream_checked(&packet, output, sizeof(output), &written) == false &&
		written == 0U && output[0U] == 0x77U;
}

/*! \brief Execute public SATP core security checks without test dispatch registries.
 * \return Zero only when all five assurance cases pass.
 */
int main(void)
{
	int failures = 0;

	printf("SATP public core assurance | disposable data | no SDK credentials\n");

	if (satpa_test_exact_frame() == true)
	{
		printf("[PASS] SATP-PUB-01: exact checked frame agreement\n");
	}
	else
	{
		printf("[FAIL] SATP-PUB-01: exact checked frame agreement: output mismatch\n");
		++failures;
	}

	if (satpa_test_destination_capacity() == true)
	{
		printf("[PASS] SATP-PUB-02: destination capacity rejection\n");
	}
	else
	{
		printf("[FAIL] SATP-PUB-02: destination capacity rejection modified output\n");
		++failures;
	}

	if (satpa_test_truncated_input() == true)
	{
		printf("[PASS] SATP-PUB-03: truncated input rejection\n");
	}
	else
	{
		printf("[FAIL] SATP-PUB-03: truncated input rejection mutated output\n");
		++failures;
	}

	if (satpa_test_body_capacity() == true)
	{
		printf("[PASS] SATP-PUB-04: parsed-body capacity rejection\n");
	}
	else
	{
		printf("[FAIL] SATP-PUB-04: parsed-body capacity rejection mutated output\n");
		++failures;
	}

	if (satpa_test_oversized_frame() == true)
	{
		printf("[PASS] SATP-PUB-05: oversized body rejection\n");
	}
	else
	{
		printf("[FAIL] SATP-PUB-05: oversized body rejection modified output\n");
		++failures;
	}

	printf("SATP public assurance summary: %d passed, %d failed\n", 5 - failures, failures);
	return (failures == 0) ? 0 : 1;
}
