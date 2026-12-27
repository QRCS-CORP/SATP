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

/*! \file listener.c
 * \brief Native server controller using ephemeral credentials on an isolated hosted worker.
 */
#include "server.h"
#include "logger.h"
#include "async.h"
#include "acp.h"
#include "intutils.h"
#include "memutils.h"
#include "timestamp.h"
#include <stdio.h>

/*! \brief Run independent client protocol exchanges on this thread.
 * \param sdk Borrowed 32-byte branch seed. \param stc Borrowed 32-byte validation secret.
 * \param pass Two temporary 32-byte admission values. \param pause_listener Pause hook.
 * \param resume_listener Resume hook. \return True on all expected exchanges.
 */
extern bool residual_peer_run(const uint8_t* sdk, const uint8_t* stc, const uint8_t* pass,
	void (*pause_listener)(void), void (*resume_listener)(void));

/*! \brief Ephemeral branch, immutable until the listener joins. */
static satp_server_key m_branch;
/*! \brief Separate admission values indexed by synthetic identity, immutable until join. */
static uint8_t m_pass[64U];
/*! \brief Worker admission counter. */
static volatile int32_t m_admissions;
/*! \brief Atomic number of complete application replies. */
static volatile int32_t m_replies;
/*! \brief Atomic number of worker disconnects. */
static volatile int32_t m_disconnects;
/*! \brief Listener status consumed after join. */
static satp_errors m_result = satp_error_general_failure;

/*! \brief Check a borrowed identity and its matching disposable admission value.
 * \param cns Borrowed channel. \param msg Readable authenticated body. \param n Body length.
 * \return True only for a provisioned fixture identity with its own admission value.
 */
static bool listener_admit(satp_connection_state* cns, const uint8_t* msg, size_t n)
{
	uint8_t did[SATP_DID_SIZE] = { 0x42U };
	bool res;

	res = cns != NULL && msg != NULL && n == 44U && (msg[11U] == 1U || msg[11U] == 2U);

	if (res == true)
	{
		did[11U] = msg[11U];
		res = qsc_intutils_verify(did, msg, sizeof(did)) == 0 &&
			qsc_intutils_verify(m_pass + (size_t)(msg[11U] - 1U) * 32U, msg + 12U, 32U) == 0;

		if (res == true)
		{
			(void)qsc_async_atomic_int32_increment(&m_admissions);
		}
	}

	return res;
}

/*! \brief Echo a two-byte application message under the borrowed worker's transmit state.
 * \param cns Borrowed connection. \param msg Borrowed authenticated bytes. \param n Message length.
 */
static void listener_echo(satp_connection_state* cns, const uint8_t* msg, size_t n)
{
	satp_network_packet packet = { 0 };
	uint8_t body[2U + SATP_MACTAG_SIZE] = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + sizeof(body)] = { 0U };
	size_t written = 0U;

	packet.pmessage = body;

	if (n == 2U && satp_encrypt_packet(cns, msg, n, &packet) == satp_error_none &&
		satp_packet_to_stream_checked(&packet, wire, sizeof(wire), &written) && written == sizeof(wire) &&
		qsc_socket_send_all(&cns->target, wire, written, qsc_socket_send_flag_none) == written)
	{
		(void)qsc_async_atomic_int32_increment(&m_replies);
	}
	else
	{
		satp_server_quit();
	}
}

/*! \brief Count terminating sessions without retaining their connections. \param cns Borrowed worker state. */
static void listener_disconnect(satp_connection_state* cns)
{
	(void)cns;
	(void)qsc_async_atomic_int32_increment(&m_disconnects);
}

/*! \brief Own the blocking native listener through shutdown. \param arg Unused thread argument. */
static void listener_start(void* arg)
{
	(void)arg;
	m_result = satp_server_start_ipv4(&m_branch, &listener_echo, &listener_disconnect, &listener_admit);
}

/*! \brief Verify independent endpoints, concurrent admission and listener drain. \return True on complete lifecycle. */
static bool test_listener_lifecycle(void)
{
	qsc_thread thread;
	bool res;

	m_branch.sid[0U] = 0x42U;
	m_branch.expiration = qsc_timestamp_epochtime_seconds() + 600U;
	res = qsc_acp_generate(m_branch.sdk, sizeof(m_branch.sdk)) &&
		qsc_acp_generate(m_branch.stc, sizeof(m_branch.stc)) && qsc_acp_generate(m_pass, sizeof(m_pass));

	if (res == true)
	{
		thread = qsc_async_thread_create(&listener_start, &m_branch);
		res = thread != (qsc_thread)0;

		if (res == true)
		{
			qsc_async_thread_sleep(1000U);
			res = residual_peer_run(m_branch.sdk, m_branch.stc, m_pass, &satp_server_pause, &satp_server_resume);
			satp_server_quit();
			qsc_async_thread_wait(thread);
			res = res && m_result == satp_error_none && qsc_async_atomic_int32_load(&m_admissions) == 2 &&
				qsc_async_atomic_int32_load(&m_replies) == 3 && qsc_async_atomic_int32_load(&m_disconnects) == 2;
		}
	}

	qsc_memutils_secure_erase(&m_branch, sizeof(m_branch));
	qsc_memutils_secure_erase(m_pass, sizeof(m_pass));

	return res;
}

/*! \brief Run only the coordinated new endpoint lifecycle. \return Zero on full agreement. */
int main(void)
{
	bool res;

	printf("SATP residual independent client | %s | disposable loopback credentials\n", SATP_CONFIG_STRING);
	satp_logger_initialize("");
	res = test_listener_lifecycle();
	satp_logger_dispose();
	printf("[%s] SATP-RES-E04 Listener drain, status=%d admitted=%d replies=%d disconnected=%d\n",
		res == true ? "PASS" : "FAIL", (int)m_result, (int)m_admissions, (int)m_replies, (int)m_disconnects);
	printf("Summary: %d lifecycle failed\n", res == true ? 0 : 1);

	return res == true ? 0 : 1;
}
