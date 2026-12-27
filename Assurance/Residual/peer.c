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

/*! \file peer.c
 * \brief Independent SATP v2 client for disposable loopback qualification.
 * \details No SATP headers or protocol calls. Shares QSC cryptographic primitives,
 * socket and byte-order utilities. The controller owns both clients on one thread.
 */
#include "acp.h"
#include "aes.h"
#include "intutils.h"
#include "memutils.h"
#include "rcs.h"
#include "sha3.h"
#include "socketclient.h"
#include "timestamp.h"
#include <stdio.h>

#if defined(SATP_USE_AES_GCM_ENCRYPTION)
/*! \brief AES-GCM nonce and tag length in this wire profile. */
#define PEER_WIDTH 16U
/*! \brief Independently encoded 25-byte profile name. */
static const uint8_t m_profile[] = "r02-satp-aes256-keccak256";
#else
/*! \brief RCS nonce and tag length in this wire profile. */
#define PEER_WIDTH 32U
/*! \brief Independently encoded 25-byte profile name. */
static const uint8_t m_profile[] = "r01-satp-rcs256-keccak256";
#endif

/*! \brief One client owned by the controller, never used by listener threads. */
typedef struct peer_state
{
	qsc_socket socket; /*!< Owned loopback stream. */
	uint8_t kid[16U]; /*!< Device identity and zero leaf index. */
	uint8_t token[32U]; /*!< Fresh client contribution. */
	uint8_t material[2U * (32U + PEER_WIDTH)]; /*!< Client and server keys and nonce bases. */
#if !defined(SATP_USE_AES_GCM_ENCRYPTION)
	qsc_rcs_state tx; /*!< Persistent outbound RCS state. */
	qsc_rcs_state rx; /*!< Persistent inbound RCS state. */
#endif
	uint64_t sequence; /*!< Next matched request and reply sequence. */
} peer_state;

/*! \brief Client slots owned exclusively by the calling test thread. */
static peer_state m_first;
static peer_state m_second; /*!< Second independently authenticated device. */

/*! \brief Encode a 21-byte header. \param h Writable header. \param flag Wire type.
 * \param length Tagged body size. \param seq Directional sequence.
 */
static void peer_header(uint8_t* h, uint8_t flag, uint32_t length, uint64_t seq)
{
	h[0U] = flag;
	qsc_intutils_le32to8(h + 1U, length);
	qsc_intutils_le64to8(h + 5U, seq);
	qsc_intutils_le64to8(h + 13U, qsc_timestamp_epochtime_seconds());
}

/*! \brief Read and check one expected frame into a bounded controller buffer.
 * \param p Owned client. \param frame Writable header and body.
 * \param flag Expected type. \param length Exact body length. \param seq Expected sequence.
 * \return False on incomplete reception, framing mismatch or stale timestamp.
 */
static bool peer_read(peer_state* p, uint8_t* frame, uint8_t flag, size_t length, uint64_t seq)
{
	uint64_t now;
	uint64_t stamp;
	bool res;

	res = qsc_socket_receive_all(&p->socket, frame, 21U + length, qsc_socket_receive_flag_none) == 21U + length;

	if (res == true)
	{
		now = qsc_timestamp_epochtime_seconds();
		stamp = qsc_intutils_le8to64(frame + 13U);
		res = frame[0U] == flag && qsc_intutils_le8to32(frame + 1U) == length &&
			qsc_intutils_le8to64(frame + 5U) == seq && now > 60U && stamp >= now - 60U && stamp <= now + 60U;
	}

	return res;
}

/*! \brief Apply authentication using independent record state and header encoding.
 * \param p Owned client. \param enc True for transmit. \param h Borrowed 21-byte header.
 * \param out Writable body plus tag for transmit, plaintext for receive.
 * \param in Readable body including tag on receive. \param n Plaintext length.
 * \return True on successful transform. Failure terminates the fixture.
 */
static bool peer_transform(peer_state* p, bool enc, const uint8_t* h, uint8_t* out, const uint8_t* in, size_t n)
{
#if defined(SATP_USE_AES_GCM_ENCRYPTION)
	qsc_aes_gcm256_state ctx = { 0 };
	qsc_aes_keyparams kp = { 0 };
	uint8_t iv[16U] = { 0U };
	bool res;

	kp.key = p->material + (enc == true ? 0U : 48U);
	kp.keylen = 32U;
	qsc_memutils_copy(iv, kp.key + 32U, sizeof(iv));

	for (size_t i = 0U; i < 8U; ++i)
	{
		iv[8U + i] ^= h[5U + i];
	}

	kp.nonce = iv;
	kp.noncelen = sizeof(iv);
	qsc_aes_gcm256_initialize(&ctx, &kp, enc);
	qsc_aes_gcm256_set_associated(&ctx, h, 21U);
	res = qsc_aes_gcm256_transform(&ctx, out, in, n);
	qsc_aes_gcm256_dispose(&ctx);
	qsc_memutils_secure_erase(iv, sizeof(iv));

	return res;
#else
	qsc_rcs_state* ctx;

	ctx = enc == true ? &p->tx : &p->rx;
	qsc_rcs_set_associated(ctx, h, 21U);

	return qsc_rcs_transform(ctx, out, in, n);
#endif
}

/*! \brief Send and validate one protected request and reply.
 * \param p Owned admitted or admitting client. \param msg Borrowed request up to 44 bytes.
 * \param n Request size. \param expected Expected authenticated reply. \param count Reply size up to four.
 * \return True on exact authenticated agreement.
 */
static bool peer_pair(peer_state* p, const uint8_t* msg, size_t n, const uint8_t* expected, size_t count)
{
	uint8_t frame[21U + 44U + PEER_WIDTH] = { 0U };
	uint8_t plain[4U] = { 0U };
	bool res;

	peer_header(frame, 4U, (uint32_t)n + PEER_WIDTH, p->sequence);
	res = peer_transform(p, true, frame, frame + 21U, msg, n) &&
		qsc_socket_send_all(&p->socket, frame, 21U + n + PEER_WIDTH, qsc_socket_send_flag_none) == 21U + n + PEER_WIDTH &&
		peer_read(p, frame, 4U, count + PEER_WIDTH, p->sequence) &&
		peer_transform(p, false, frame, plain, frame + 21U, count) && qsc_intutils_verify(plain, expected, count) == 0;
	++p->sequence;

	return res;
}

/*! \brief Begin a client connection and send a complete request.
 * \param p Owned empty state. \param id Synthetic device suffix, one or two.
 * \return True if the request reached the socket.
 */
static bool peer_begin(peer_state* p, uint8_t id)
{
	uint8_t request[69U] = { 0U };
	qsc_ipinfo_ipv4_address address;
	bool res;

	address = qsc_ipinfo_ipv4_address_loopback();
	qsc_socket_client_initialize(&p->socket);
	p->kid[0U] = 0x42U;
	p->kid[11U] = id;
	res = qsc_acp_generate(p->token, sizeof(p->token)) &&
		qsc_socket_client_connect_ipv4(&p->socket, &address, 2701U) == qsc_socket_exception_success;

	if (res == true)
	{
		(void)qsc_socket_set_option(&p->socket, qsc_socket_protocol_socket, qsc_socket_option_receive_time_out, 8000);
		peer_header(request, 1U, 48U, 0U);
		qsc_memutils_copy(request + 21U, p->kid, 16U);
		qsc_memutils_copy(request + 37U, p->token, 32U);
		res = qsc_socket_send_all(&p->socket, request, sizeof(request), qsc_socket_send_flag_none) == sizeof(request);
	}

	return res;
}

/*! \brief Validate server confirmation, derive both directions and verify protected admission.
 * \param p Owned pending state. \param sdk Test-only 32-byte branch seed.
 * \param stc Test-only 32-byte validation secret. \param pass Test-only 32-byte admission value.
 * \return True on complete v2 transcript and matching branch acknowledgement.
 */
static bool peer_finish(peer_state* p, const uint8_t* sdk, const uint8_t* stc, const uint8_t* pass)
{
	uint8_t response[21U + 64U + PEER_WIDTH] = { 0U };
	uint8_t context[106U] = { 2U };
	uint8_t leaf[32U] = { 0U };
	uint8_t check[32U] = { 0U };
	uint8_t actual[32U] = { 0U };
	uint8_t auth[44U] = { 0U };
	bool res;

	res = peer_read(p, response, 2U, 64U + PEER_WIDTH, 0U);

	if (res == true)
	{
		qsc_memutils_copy(context + 1U, m_profile, 25U);
		qsc_memutils_copy(context + 26U, p->kid, 16U);
		qsc_memutils_copy(context + 42U, p->token, 32U);
		qsc_memutils_copy(context + 74U, response + 21U, 32U);
		qsc_cshake256_compute(leaf, sizeof(leaf), sdk, 32U, NULL, 0U, p->kid, 16U);
		qsc_cshake256_compute(p->material, sizeof(p->material), leaf, 32U, m_profile, 25U, context, sizeof(context));
		qsc_cshake256_compute(check, sizeof(check), context, sizeof(context), leaf, 32U, stc, 32U);
#if !defined(SATP_USE_AES_GCM_ENCRYPTION)
		qsc_rcs_keyparams kp = { 0 };

		kp.key = p->material;
		kp.keylen = 32U;
		kp.nonce = p->material + 32U;
		qsc_rcs_initialize(&p->tx, &kp, true);
		kp.key = p->material + 64U;
		kp.nonce = p->material + 96U;
		qsc_rcs_initialize(&p->rx, &kp, false);
#endif
		res = peer_transform(p, false, response, actual, response + 53U, 32U) &&
			qsc_intutils_verify(actual, check, sizeof(check)) == 0;

		if (res == true)
		{
			qsc_memutils_copy(auth, p->kid, 12U);
			qsc_memutils_copy(auth + 12U, pass, 32U);
			p->sequence = 2U;
			res = peer_pair(p, auth, sizeof(auth), p->kid, 4U);
		}
	}

	qsc_memutils_secure_erase(auth, sizeof(auth));
	qsc_memutils_secure_erase(actual, sizeof(actual));
	qsc_memutils_secure_erase(check, sizeof(check));
	qsc_memutils_secure_erase(leaf, sizeof(leaf));

	return res;
}

/*! \brief Close and erase a complete or partially initialized client. \param p Owned state. */
static void peer_close(peer_state* p)
{
	if (p->socket.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&p->socket);
	}

	qsc_memutils_secure_erase(p, sizeof(*p));
}

/*! \brief Run two concurrent authenticated sessions, including a paused admission.
 * \param sdk Borrowed 32-byte branch seed for disposable provisioning.
 * \param stc Borrowed 32-byte validation secret. \param pass Two borrowed 32-byte values.
 * \param pause_listener Controller pause function. \param resume_listener Controller resume function.
 * \return True only after both admissions and independent protected echoes.
 */
bool residual_peer_run(const uint8_t* sdk, const uint8_t* stc, const uint8_t* pass,
	void (*pause_listener)(void), void (*resume_listener)(void))
{
	const uint8_t first[2U] = { 0x01U, 0xACU };
	const uint8_t second[2U] = { 0x02U, 0xC3U };
	struct timeval delay = { 0, 400000 };
	bool res;

	m_second.socket.connection = QSC_UNINITIALIZED_SOCKET;
	res = peer_begin(&m_first, 1U) && peer_finish(&m_first, sdk, stc, pass);
	printf("[%s] SATP-RES-E01 Independent client confirmation and admission\n", res == true ? "PASS" : "FAIL");

	if (res == true)
	{
		pause_listener();
		res = peer_begin(&m_second, 2U) && qsc_socket_receive_ready(&m_second.socket, &delay) == false &&
			peer_pair(&m_first, first, sizeof(first), first, sizeof(first));
		resume_listener();
		res = res && peer_finish(&m_second, sdk, stc, pass + 32U);
		printf("[%s] SATP-RES-E02 Queued admission, active service and resume\n", res == true ? "PASS" : "FAIL");
	}

	if (res == true)
	{
		res = qsc_memutils_are_equal(m_first.material, m_second.material, sizeof(m_first.material)) == false &&
			peer_pair(&m_second, second, sizeof(second), second, sizeof(second)) &&
			peer_pair(&m_first, second, sizeof(second), second, sizeof(second));
		printf("[%s] SATP-RES-E03 Overlapping authenticated sessions and independent record state\n", res == true ? "PASS" : "FAIL");
	}

	peer_close(&m_second);
	peer_close(&m_first);

	return res;
}
