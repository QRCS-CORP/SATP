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

/*! \file residual.c
 * \brief Public SATP residual protocol and deterministic failure checks.
 * \details Synthetic credentials only; GNU linker wrapping is restricted to this standalone Linux test.
 */
#include "satp.h"
#include "satpcipher.h"
#include "satpcredential.h"
#include "kex.h"
#include "server.h"
#include "acp.h"
#include "memutils.h"
#include "intutils.h"
#include "timestamp.h"
#include <stdio.h>

/*! \brief Test-only switch controlling the entropy provider failure. */
static bool m_entropy_fail;

/*! \brief Real pinned QSC entropy entry point, resolved by GNU linker wrapping.
 * \param output Writable length-byte buffer.
 * \param length Requested byte count.
 * \return True on successful acquisition.
 */
bool __real_qsc_acp_generate(uint8_t* output, size_t length);

/*! \brief Inject deterministic entropy failure into the isolated executable.
 * \param output Writable length-byte buffer.
 * \param length Requested byte count.
 * \return False when injection is enabled, otherwise real provider result.
 */
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	if (m_entropy_fail == true)
	{
		return false;
	}

	return __real_qsc_acp_generate(output, length);
}

/*! \brief Check canonical little-endian packet encoding against an independently specified literal.
 * \return True if both decoded fields and encoded frame equal the literal.
 */
static bool satppa_wire_fixture(void)
{
	const uint8_t fixture[SATP_HEADER_SIZE + 3U] = {
		0x04U, 0x03U, 0U, 0U, 0U, 0x08U, 0x07U, 0x06U, 0x05U, 0x04U, 0x03U, 0x02U, 0x01U,
		0x18U, 0x17U, 0x16U, 0x15U, 0x14U, 0x13U, 0x12U, 0x11U, 0xA1U, 0x00U, 0xB2U
	};
	uint8_t body[3U] = { 0U };
	uint8_t encoded[sizeof(fixture)] = { 0U };
	satp_network_packet p = { 0U };
	size_t written = 0U;

	p.pmessage = body;

	return satp_stream_to_packet_checked(fixture, sizeof(fixture), &p, sizeof(body)) == true &&
		p.flag == satp_flag_encrypted_message && p.msglen == 3U &&
		p.sequence == UINT64_C(0x0102030405060708) && p.utctime == UINT64_C(0x1112131415161718) &&
		body[0U] == 0xA1U && body[1U] == 0U && body[2U] == 0xB2U &&
		satp_packet_to_stream_checked(&p, encoded, sizeof(encoded), &written) == true &&
		written == sizeof(fixture) && qsc_intutils_verify(fixture, encoded, sizeof(fixture)) == 0;
}

/*! \brief Check zero-length and maximum-length checked-frame boundaries.
 * \return True when exact capacities are accepted and excess/truncated frames are rejected.
 */
static bool satppa_frame_boundaries(void)
{
	uint8_t body[SATP_MESSAGE_MAX] = { 0U };
	uint8_t output[SATP_MESSAGE_MAX] = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_MESSAGE_MAX] = { 0U };
	satp_network_packet p = { 0U };
	satp_network_packet decoded = { 0U };
	size_t written = 0U;
	bool result;

	p.flag = satp_flag_encrypted_message;
	result = satp_packet_to_stream_checked(&p, wire, SATP_HEADER_SIZE, &written) == true &&
		written == SATP_HEADER_SIZE && satp_stream_to_packet_checked(wire, written, &decoded, 0U) == true;
	p.pmessage = body;
	p.msglen = SATP_MESSAGE_MAX;
	body[SATP_MESSAGE_MAX - 1U] = 0xA5U;
	decoded.pmessage = output;

	result = result && satp_packet_to_stream_checked(&p, wire, sizeof(wire), &written) == true &&
		written == sizeof(wire) && satp_stream_to_packet_checked(wire, written, &decoded, sizeof(output)) == true &&
		decoded.msglen == SATP_MESSAGE_MAX && qsc_intutils_verify(body, output, sizeof(body)) == 0 &&
		satp_stream_to_packet_checked(wire, written - 1U, &decoded, sizeof(output)) == false &&
		satp_stream_to_packet_checked(wire, written, &decoded, sizeof(output) - 1U) == false;

	return result;
}

/*! \brief Check clock overflow, stale/future time and invalid type/sequence rejection.
 * \return True when the current timestamp is accepted and invalid metadata is rejected.
 */
static bool satppa_header_freshness(void)
{
	uint8_t body[2U] = { 0U };
	satp_network_packet p = { 0U };
	uint64_t now;
	bool result;

	satp_packet_header_create(&p, satp_flag_connect_request, 7U, sizeof(body));
	p.pmessage = body;
	now = p.utctime;
	result = satp_packet_header_validate(&p, satp_flag_connect_request, 7U, sizeof(body)) == satp_error_none &&
		satp_packet_header_validate(&p, satp_flag_connect_request, 8U, sizeof(body)) != satp_error_none &&
		satp_packet_header_validate(&p, satp_flag_connect_response, 7U, sizeof(body)) != satp_error_none &&
		satp_packet_header_validate(&p, satp_flag_connect_request, 7U, sizeof(body) + 1U) != satp_error_none;
	p.utctime = 0U;
	result = result && satp_packet_time_valid(&p) == false;
	p.utctime = UINT64_MAX;
	result = result && satp_packet_time_valid(&p) == false;

	if (now > 120U && now < UINT64_MAX - 120U)
	{
		p.utctime = now - 120U;
		result = result && satp_packet_time_valid(&p) == false;
		p.utctime = now + 120U;
		result = result && satp_packet_time_valid(&p) == false;
	}
	else
	{
		result = false;
	}

	return result;
}

/*! \brief Check master issuance and passphrase generation erase outputs on entropy failure.
 * \return True if both calls fail closed with formally initialized zero outputs.
 */
static bool satppa_entropy_failure(void)
{
	satp_master_key master = { 0U };
	uint8_t mid[SATP_MID_SIZE] = { 0U };
	char pass[SATP_HASH_SIZE] = { 0U };
	uint8_t zeros[SATP_HASH_SIZE] = { 0U };
	bool result;

	master.mdk[0U] = 0xA5U;
	pass[0U] = 'x';
	m_entropy_fail = true;
	result = satp_generate_master_key(&master, mid) == false &&
		qsc_memutils_zeroed(&master, sizeof(master)) == true;

	if (satp_server_passphrase_generate_checked(pass, sizeof(pass)) != false ||
		qsc_intutils_verify((const uint8_t*)pass, zeros, sizeof(pass)) != 0)
	{
		result = false;
	}

	m_entropy_fail = false;
	return result;
}

/*! \brief Verify entropy failure before branch issuance clears the complete destination.
 * \return True only if the issued credential is rejected and erased.
 */
static bool satppa_branch_entropy_failure(void)
{
	satp_master_key master = { 0U };
	satp_server_key branch = { 0U };
	uint8_t mid[SATP_MID_SIZE] = { 1U };
	uint8_t sid[SATP_SID_SIZE] = { 1U };
	bool result;

	result = satp_generate_master_key(&master, mid);

	if (result == true)
	{
		branch.sdk[0U] = 0xA5U;
		m_entropy_fail = true;
		result = satp_generate_server_key(&branch, &master, sid) == false &&
			qsc_memutils_zeroed(&branch, sizeof(branch)) == true;
		m_entropy_fail = false;
	}

	qsc_memutils_secure_erase(&master, sizeof(master));
	qsc_memutils_secure_erase(&branch, sizeof(branch));
	return result;
}

/*! \brief Execute the named public residual scenarios.
 * \return Zero only when every requirement passes.
 */
int main(void)
{
	unsigned int failures = 0U;

	printf("SATP PA-02 public residual assurance | %s | synthetic inputs\n", SATP_CONFIG_STRING);

	if (satppa_wire_fixture() == true)
	{
		printf("[PASS] SATP-PA-RT01 independent canonical wire bytes\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-RT01 canonical endian/field/body disagreement\n");
		++failures;
	}

	if (satppa_frame_boundaries() == true)
	{
		printf("[PASS] SATP-PA-RT02 frame capacity extremes\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-RT02 zero/maximum frame or rejection contract\n");
		++failures;
	}

	if (satppa_header_freshness() == true)
	{
		printf("[PASS] SATP-PA-RT03 time/sequence/flag validation\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-RT03 invalid freshness or handshake metadata accepted\n");
		++failures;
	}

	if (satppa_entropy_failure() == true)
	{
		printf("[PASS] SATP-PA-RT04 entropy-failed master/passphrase erased\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-RT04 entropy failure did not reject/erase\n");
		++failures;
	}

	if (satppa_branch_entropy_failure() == true)
	{
		printf("[PASS] SATP-PA-RT05 entropy-failed branch issuance erased\n");
	}
	else
	{
		printf("[FAIL] SATP-PA-RT05 branch entropy failure or output not erased\n");
		++failures;
	}

	printf("SATP residual summary: %u/5 passed\n", 5U - failures);
	return failures == 0U ? 0 : 1;
}
