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

/*! \file transport_regression.c
 * \brief Targeted Linux regressions for server receive allocation and the client error header.
 * \details One thread owns both endpoints of each local socket pair. The test substitutes
 * the initial exchange only. Admission, record processing and socket cleanup use native code.
 */
#include "client.h"
#include "satpcipher.h"
#include "intutils.h"
#include "memutils.h"
#include <stdio.h>
#if !defined(QSC_SYSTEM_OS_LINUX)
#	error This fixture requires Linux socket pairs and GNU linker wrapping.
#endif
#include <sys/socket.h>

/* Exercise the private worker in this executable without changing its linkage in the library. */
#include "server.c"

/*! \brief Public disposable identity and passphrase for the single admission callback. */
static const uint8_t m_request[SATP_DID_SIZE + SATP_HASH_SIZE] = { 0x42U };
/*! \brief Number of successful admission callbacks. */
static unsigned int m_admissions;
/*! \brief Number of receive calls after admission, including attempts after allocation failure. */
static unsigned int m_reads;
/*! \brief Number of complete post-admission headers read. */
static unsigned int m_headers;
/*! \brief Number of record buffer resize failures injected. */
static unsigned int m_failures;
/*! \brief Number of unexpected plaintext deliveries. */
static unsigned int m_deliveries;
/*! \brief Number of worker disconnect notifications. */
static unsigned int m_disconnects;

/*! \brief Attach two local stream endpoints to previously unused QSC socket objects.
 * \param first First writable endpoint, owned by the caller on success.
 * \param second Second writable endpoint, owned by the caller on success.
 * \return True on success, otherwise both objects are unchanged.
 */
static bool transport_pair(qsc_socket* first, qsc_socket* second)
{
	int fd[2U];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		return false;
	}

	first->connection = fd[0U];
	first->connection_status = qsc_socket_state_connected;
	second->connection = fd[1U];
	second->connection_status = qsc_socket_state_connected;

	return true;
}

/*! \brief Initialize one test direction with disposable public material.
 * \param state Exclusively owned directional state.
 * \param marker Test byte distinguishing the two directions.
 * \param encrypt True for transmission, false for reception.
 */
static void transport_initialize(satp_cipher_state* state, uint8_t marker, bool encrypt)
{
	satp_cipher_keyparams kp = { 0U };
	uint8_t key[SATP_SKEY_SIZE] = { 0U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0x33U };

	key[0U] = marker;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	kp.noncelen = sizeof(nonce);
#endif
	satp_cipher_initialize(state, &kp, encrypt);
	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));
}

/*! \brief Supply an established test channel before native admission.
 * \param svs Borrowed temporary exchange state, erased before return.
 * \param cns Exclusive worker slot with a connected local socket.
 * \param did Writable SATP_DID_SIZE-byte test identity.
 * \return The success status for the simulated exchange. No handshake is tested.
 */
satp_errors __wrap_satp_kex_server_key_exchange_bound(satp_kex_server_state* svs, satp_connection_state* cns, uint8_t* did)
{
	qsc_memutils_secure_erase(svs, sizeof(*svs));
	qsc_memutils_copy(did, m_request, SATP_DID_SIZE);
	transport_initialize(&cns->rxcpr, 0x11U, false);
	transport_initialize(&cns->txcpr, 0x22U, true);
	cns->rxseq = 1U;
	cns->txseq = 1U;
	cns->exflag = satp_flag_session_established;

	return satp_error_none;
}

/*! \brief Read through the original QSC transport.
 * \param sock Borrowed connected socket.
 * \param output Writable length-byte buffer.
 * \param length Requested byte count.
 * \param flag Native receive flags.
 * \return Received byte count.
 */
size_t __real_qsc_socket_receive_all(const qsc_socket* sock, uint8_t* output, size_t length, qsc_socket_receive_flags flag);

/*! \brief Count post-admission calls and stop an unexpected read after resize failure.
 * \param sock Borrowed worker socket.
 * \param output Writable length-byte buffer.
 * \param length Requested byte count.
 * \param flag Native receive flags.
 * \return Received byte count or zero on an unexpected read.
 */
size_t __wrap_qsc_socket_receive_all(const qsc_socket* sock, uint8_t* output, size_t length, qsc_socket_receive_flags flag)
{
	size_t count;

	if (m_admissions != 0U)
	{
		++m_reads;

		if (m_failures != 0U)
		{
			return 0U;
		}
	}

	count = __real_qsc_socket_receive_all(sock, output, length, flag);

	if (m_admissions != 0U && length == SATP_HEADER_SIZE && count == length)
	{
		++m_headers;
	}

	return count;
}

/*! \brief Resize an ordinary allocation through QSC.
 * \param block Owned allocation.
 * \param length Requested nonzero size in bytes.
 * \return Replacement block or NULL with the original allocation retained.
 */
void* __real_qsc_memutils_realloc(void* block, size_t length);

/*! \brief Fail the resize for the queued one-byte application record after admission.
 * \param block Owned allocation, retained on failure.
 * \param length Requested nonzero size in bytes.
 * \return NULL for the selected resize, otherwise the QSC result.
 */
void* __wrap_qsc_memutils_realloc(void* block, size_t length)
{
	if (m_headers == 1U && length == SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U)
	{
		++m_failures;
		return NULL;
	}

	return __real_qsc_memutils_realloc(block, length);
}

/*! \brief Admit the single disposable identity and passphrase.
 * \param cns Borrowed worker slot valid during this callback.
 * \param message Borrowed plaintext valid during this callback.
 * \param length Readable bytes in message.
 * \return True only on a complete match.
 */
static bool transport_admit(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	if (cns != NULL && message != NULL && length == sizeof(m_request) && qsc_intutils_verify(message, m_request, length) == 0)
	{
		++m_admissions;
		return true;
	}

	return false;
}

/*! \brief Count an unexpected delivery without retaining the borrowed data.
 * \param cns Borrowed worker slot.
 * \param message Borrowed plaintext.
 * \param length Plaintext size in bytes.
 */
static void transport_receive(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	(void)cns;
	(void)message;
	(void)length;
	++m_deliveries;
}

/*! \brief Record the disconnect before slot release.
 * \param cns Borrowed worker slot, valid for this callback only.
 */
static void transport_disconnect(satp_connection_state* cns)
{
	(void)cns;
	++m_disconnects;
}

/*! \brief Queue a complete protected fixture record on the local stream.
 * \param peer Exclusively owned transmit state and socket.
 * \param message Readable test plaintext of at most sizeof(m_request) bytes.
 * \param length Number of plaintext bytes.
 * \return True if the full record was queued.
 */
static bool transport_queue(satp_connection_state* peer, const uint8_t* message, size_t length)
{
	satp_network_packet packet = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + sizeof(m_request) + SATP_MACTAG_SIZE] = { 0U };
	size_t size;

	packet.pmessage = wire + SATP_HEADER_SIZE;

	if (length > sizeof(m_request) || satp_encrypt_packet(peer, message, length, &packet) != satp_error_none)
	{
		return false;
	}

	satp_packet_header_serialize(&packet, wire);
	size = SATP_HEADER_SIZE + length + SATP_MACTAG_SIZE;

	return qsc_socket_send_all(&peer->target, wire, size, qsc_socket_send_flag_none) == size;
}

/*! \brief Verify that the LF51 resize failure terminates the worker before another read.
 * \return True for one header, one failed resize, no more reads or delivery, one disconnect and a released slot.
 */
static bool transport_server_resize_test(void)
{
	satp_connection_state peer = { 0U };
	satp_server_key key = { 0U };
	satp_connection_state* slot;
	server_receiver_state* receiver;
	uint8_t data = 0x41U;
	bool released;
	bool res;

	res = false;
	released = false;
	peer.target.connection = QSC_UNINITIALIZED_SOCKET;
	key.sid[0U] = m_request[0U];

	if (satp_connections_initialize(1U) == true)
	{
		slot = satp_connections_next();

		if (slot != NULL && transport_pair(&slot->target, &peer.target) == true)
		{
			transport_initialize(&peer.txcpr, 0x11U, true);
			peer.exflag = satp_flag_session_established;
			peer.txseq = 1U;

			if (transport_queue(&peer, m_request, sizeof(m_request)) == true &&
				transport_queue(&peer, &data, sizeof(data)) == true &&
				qsc_socket_shut_down(&peer.target, qsc_socket_shut_down_flag_send) == qsc_socket_exception_success)
			{
				receiver = (server_receiver_state*)qsc_memutils_malloc(sizeof(*receiver));

				if (receiver != NULL)
				{
					qsc_memutils_clear(receiver, sizeof(*receiver));
					qsc_memutils_copy(receiver->sid, key.sid, SATP_SID_SIZE);
					receiver->skey = &key;
					receiver->pcns = slot;
					receiver->authentication_callback = &transport_admit;
					receiver->receive_callback = &transport_receive;
					receiver->disconnect_callback = &transport_disconnect;

					/* The native worker owns this allocation and the reserved slot. */
					server_receive_loop(receiver);
					released = satp_connections_available() == 1U && satp_connections_active(0U) == false;
					res = released && m_admissions == 1U && m_reads == 1U && m_headers == 1U &&
						m_failures == 1U && m_disconnects == 1U && m_deliveries == 0U;
				}
			}

			(void)qsc_socket_close_socket(&peer.target);
			satp_connection_dispose(&peer);
		}

		if (satp_connections_active(0U) == true)
		{
			satp_connections_close_reset(0U);
		}

		satp_connections_dispose();
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	printf("LF51 admissions=%u reads=%u headers=%u resize_failures=%u disconnects=%u deliveries=%u released=%d\n",
		m_admissions, m_reads, m_headers, m_failures, m_disconnects, m_deliveries, (int)released);

	return res;
}

/*! \brief Verify the full LF55 pre-session error frame from the legacy client helper.
 * \return True if exactly one standard frame carries the requested status and a valid UTC timestamp.
 */
static bool transport_client_error_test(void)
{
	qsc_socket sender = { 0U };
	qsc_socket peer = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_ERROR_MESSAGE_SIZE + 1U] = { 0U };
	uint8_t body[SATP_ERROR_MESSAGE_SIZE] = { 0U };
	ssize_t size;
	bool res;

	if (transport_pair(&sender, &peer) == false)
	{
		printf("LF55 local socket pair creation failed\n");
		return false;
	}

	size = -1;
	packet.pmessage = body;
	satp_client_send_error(&sender, satp_error_invalid_input);

	if (qsc_socket_shut_down(&sender, qsc_socket_shut_down_flag_send) == qsc_socket_exception_success)
	{
		/* Read one byte beyond the expected length to detect extra output before EOF. */
		size = recv(peer.connection, wire, sizeof(wire), MSG_WAITALL);
	}

	res = size == (ssize_t)(SATP_HEADER_SIZE + SATP_ERROR_MESSAGE_SIZE) &&
		satp_stream_to_packet_checked(wire, (size_t)size, &packet, sizeof(body)) == true &&
		packet.flag == satp_flag_error_condition && packet.msglen == 1U && packet.sequence == SATP_ERROR_SEQUENCE &&
		satp_packet_time_valid(&packet) == true && body[0U] == (uint8_t)satp_error_invalid_input;
	printf("LF55 bytes=%zd flag=%u length=%u sequence=%llu utc=%llu status=%u\n", size,
		(unsigned int)packet.flag, (unsigned int)packet.msglen, (unsigned long long)packet.sequence,
		(unsigned long long)packet.utctime, (unsigned int)body[0U]);
	(void)qsc_socket_close_socket(&sender);
	(void)qsc_socket_close_socket(&peer);

	return res;
}

/*! \brief Run the two transport regressions sequentially without user input.
 * \return Zero if both tests passed, one otherwise.
 */
int main(void)
{
	unsigned int passed = 0U;

	printf("SATP transport regression | Linux local sockets | %s\n", SATP_CONFIG_STRING);
	satp_logger_initialize("");

	if (transport_server_resize_test() == true)
	{
		printf("[PASS] SATP-TR-01 Server resize failure stopped reads and released the slot\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-TR-01 Server resize failure, read boundary or worker cleanup mismatch\n");
	}

	if (transport_client_error_test() == true)
	{
		printf("[PASS] SATP-TR-02 Client sent one complete pre-session error frame\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-TR-02 Client error frame size, header or status mismatch\n");
	}

	satp_logger_dispose();
	printf("Summary: %u passed, %u failed\n", passed, 2U - passed);

	return passed == 2U ? 0 : 1;
}
