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

/*! \file cleanup_regression.c
 * \brief TR-03 automatic cleanup after unsuccessful client authentication.
 * \details The native IPv4 and IPv6 entry points own the client endpoint. A local
 * socket pair and a simulated exchange isolate the authentication request. Each
 * case uses a new connection. No listener, external host or persistent key is used.
 * \note Run the four cases sequentially. The linker hooks share one observation record.
 */
#include "client.h"
#include "kex.h"
#include "logger.h"
#include "memutils.h"
#include "satpcipher.h"
#include "socketclient.h"
#include <stdio.h>
#if !defined(QSC_SYSTEM_OS_LINUX)
#	error This fixture requires Linux socket pairs and GNU linker wrapping.
#endif
#include <sys/socket.h>

/*! \struct cleanup_observation
 * \brief State owned by a single synchronous client attempt and its linker hooks.
 */
typedef struct cleanup_observation
{
	qsc_socket peer; /*!< Test-owned peer retained until the client returns. */
	unsigned int transforms; /*!< Transform attempts including any close record. */
	unsigned int sends; /*!< Calls to the all-or-zero send interface. */
	unsigned int faults; /*!< Injections at the expected request boundary. */
	unsigned int closes; /*!< Calls to the native connection close routine. */
	unsigned int disposals; /*!< Calls to the native connection disposal routine. */
	unsigned int outbound; /*!< Unexpected sender callbacks. */
	unsigned int inbound; /*!< Unexpected receiver callbacks. */
	uint64_t sequence; /*!< Transmit sequence immediately after native close. */
	bool ipv6; /*!< Requested native address family. */
	bool fail_transform; /*!< True selects transform failure, false selects incomplete write. */
	bool connected; /*!< The client still owned a connected socket at cleanup. */
	bool notify; /*!< Native close notification argument. */
	bool closed; /*!< The native handle was released before disposal. */
	bool disposed; /*!< The native counters and session flag were reset. */
} cleanup_observation; /*!< One connection's measurements. */

/*! \brief Shared observations for the current case only. */
static cleanup_observation m_case;

/*! \brief Connect a native client to a disposable peer without a network listener.
 * \param sock Initialized socket owned by the client.
 * \param ipv6 True if called from the IPv6 entry point.
 * \return Success for one matching local connection, otherwise a socket error.
 */
static qsc_socket_exceptions cleanup_connect(qsc_socket* sock, bool ipv6)
{
	int fd[2U];

	if (m_case.ipv6 != ipv6 || m_case.peer.connection != QSC_UNINITIALIZED_SOCKET ||
		socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		return qsc_socket_exception_error;
	}

	sock->connection = fd[0U];
	sock->connection_status = qsc_socket_state_connected;
	m_case.peer.connection = fd[1U];
	m_case.peer.connection_status = qsc_socket_state_connected;

	return qsc_socket_exception_success;
}

/*! \brief Supply the local connection for the IPv4 client.
 * \param sock Borrowed client socket.
 * \param address Unused test address.
 * \param port Unused test port.
 * \return Local connection status.
 */
qsc_socket_exceptions __wrap_qsc_socket_client_connect_ipv4(qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port)
{
	(void)address;
	(void)port;

	return cleanup_connect(sock, false);
}

/*! \brief Supply the local connection for the IPv6 client.
 * \param sock Borrowed client socket.
 * \param address Unused test address.
 * \param port Unused test port.
 * \return Local connection status.
 */
qsc_socket_exceptions __wrap_qsc_socket_client_connect_ipv6(qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port)
{
	(void)address;
	(void)port;

	return cleanup_connect(sock, true);
}

/*! \brief Supply a disposable established channel immediately before authentication.
 * \param cls Temporary client exchange state, erased before return.
 * \param cns Borrowed connection with exclusive access to both directions.
 * \return Success for the simulated exchange.
 */
satp_errors __wrap_satp_kex_client_key_exchange(satp_kex_client_state* cls, satp_connection_state* cns)
{
	satp_cipher_keyparams kp = { 0U };
	uint8_t key[SATP_SKEY_SIZE] = { 0x11U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0x35U };

	qsc_memutils_secure_erase(cls, sizeof(*cls));
	key[1U] = (uint8_t)m_case.ipv6;
	key[2U] = (uint8_t)m_case.fail_transform;
	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	kp.noncelen = sizeof(nonce);
#endif
	satp_cipher_initialize(&cns->rxcpr, &kp, false);
	key[0U] = 0x22U;
	satp_cipher_initialize(&cns->txcpr, &kp, true);
	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));
	cns->exflag = satp_flag_session_established;
	cns->rxseq = 1U;
	cns->txseq = 1U;

	return satp_error_none;
}

#if defined(SATP_USE_RCS_ENCRYPTION)
/*! \brief Invoke the pinned RCS transform.
 * \param ctx Owned cipher state.
 * \param output Writable record with tag capacity.
 * \param input Borrowed request bytes.
 * \param length Plaintext length.
 * \return Transform status.
 */
bool __real_qsc_rcs_transform(qsc_rcs_state* ctx, uint8_t* output, const uint8_t* input, size_t length);

/*! \brief Count RCS transforms and optionally reject the authentication request.
 * \param ctx Owned cipher state.
 * \param output Writable record with tag capacity.
 * \param input Borrowed request bytes.
 * \param length Plaintext length.
 * \return False on the injected failure, otherwise the RCS result.
 */
bool __wrap_qsc_rcs_transform(qsc_rcs_state* ctx, uint8_t* output, const uint8_t* input, size_t length)
#else
/*! \brief Invoke the pinned AES-GCM transform.
 * \param ctx Owned cipher state.
 * \param output Writable record with tag capacity.
 * \param input Borrowed request bytes.
 * \param length Plaintext length.
 * \return Transform status.
 */
bool __real_qsc_aes_gcm256_transform(qsc_aes_gcm256_state* ctx, uint8_t* output, const uint8_t* input, size_t length);

/*! \brief Count AES-GCM transforms and optionally reject the authentication request.
 * \param ctx Owned cipher state.
 * \param output Writable record with tag capacity.
 * \param input Borrowed request bytes.
 * \param length Plaintext length.
 * \return False on the injected failure, otherwise the AES-GCM result.
 */
bool __wrap_qsc_aes_gcm256_transform(qsc_aes_gcm256_state* ctx, uint8_t* output, const uint8_t* input, size_t length)
#endif
{
	++m_case.transforms;

	if (m_case.fail_transform == true && m_case.transforms == 1U && length == SATP_DID_SIZE + SATP_HASH_SIZE)
	{
		++m_case.faults;
		return false;
	}

#if defined(SATP_USE_RCS_ENCRYPTION)
	return __real_qsc_rcs_transform(ctx, output, input, length);
#else
	return __real_qsc_aes_gcm256_transform(ctx, output, input, length);
#endif
}

/*! \brief Send through the native QSC socket.
 * \param sock Borrowed connected test socket.
 * \param input Borrowed frame bytes.
 * \param length Number of bytes to send.
 * \param flag QSC send flags.
 * \return The full byte count or zero on failure.
 */
size_t __real_qsc_socket_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag);

/*! \brief Inject an incomplete request after writing its entire header to the peer.
 * \param sock Borrowed connected test socket.
 * \param input Borrowed frame bytes.
 * \param length Number of bytes requested.
 * \param flag QSC send flags.
 * \return Zero on the injected write failure, otherwise the native send result.
 */
size_t __wrap_qsc_socket_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag)
{
	++m_case.sends;

	if (m_case.fail_transform == false && m_case.sends == 1U &&
		length == SATP_HEADER_SIZE + SATP_DID_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE)
	{
		if (__real_qsc_socket_send_all(sock, input, SATP_HEADER_SIZE, flag) == SATP_HEADER_SIZE)
		{
			++m_case.faults;
		}

		/* QSC reports zero when a write fails after partial progress. */
		return 0U;
	}

	return __real_qsc_socket_send_all(sock, input, length, flag);
}

/*! \brief Invoke the native close routine.
 * \param cns Exclusively borrowed client state.
 * \param err Closing status.
 * \param notify True to attempt a close record.
 */
void __real_satp_connection_close(satp_connection_state* cns, satp_errors err, bool notify);

/*! \brief Observe the close policy without replacing native socket cleanup.
 * \param cns Exclusively borrowed client state.
 * \param err Closing status.
 * \param notify True to attempt a close record.
 */
void __wrap_satp_connection_close(satp_connection_state* cns, satp_errors err, bool notify)
{
	++m_case.closes;
	m_case.connected = qsc_socket_is_connected(&cns->target);
	m_case.notify = notify;
	__real_satp_connection_close(cns, err, notify);
	m_case.sequence = cns->txseq;
	m_case.closed = cns->target.connection == QSC_UNINITIALIZED_SOCKET;
}

/*! \brief Invoke native session disposal.
 * \param cns Exclusively borrowed client state.
 */
void __real_satp_connection_dispose(satp_connection_state* cns);

/*! \brief Observe the native reset before the client frees its connection.
 * \param cns Exclusively borrowed client state.
 */
void __wrap_satp_connection_dispose(satp_connection_state* cns)
{
	++m_case.disposals;
	__real_satp_connection_dispose(cns);
	m_case.disposed = m_case.closed && cns->exflag == satp_flag_none && cns->txseq == 0U && cns->rxseq == 0U;
}

/*! \brief Count unexpected sender activation.
 * \param cns Connection borrowed only during the callback.
 */
static void cleanup_sender(satp_connection_state* cns)
{
	(void)cns;
	++m_case.outbound;
}

/*! \brief Count unexpected plaintext delivery.
 * \param cns Connection borrowed only during the callback.
 * \param message Borrowed plaintext bytes.
 * \param length Number of readable bytes.
 */
static void cleanup_receiver(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	(void)cns;
	(void)message;
	(void)length;
	++m_case.inbound;
}

/*! \brief Observe automatic cleanup through a single native connection attempt.
 * \param ipv6 True for the IPv6 entry point, false for IPv4.
 * \param fail_transform True for a failed transform, false for a partial write.
 * \return True for the exact failure, silent socket closure, disposal and peer EOF.
 */
static bool cleanup_attempt(bool ipv6, bool fail_transform)
{
	satp_device_key key = { 0U };
	uint8_t pass[SATP_HASH_SIZE] = { 0x41U };
	uint8_t wire[SATP_HEADER_SIZE + 1U] = { 0U };
	satp_errors status;
	ssize_t bytes;
	bool eof;

	qsc_memutils_clear(&m_case, sizeof(m_case));
	m_case.peer.connection = QSC_UNINITIALIZED_SOCKET;
	m_case.ipv6 = ipv6;
	m_case.fail_transform = fail_transform;
	key.ktree[0U] = 0x44U;
	key.expiration = UINT64_MAX;
	key.spass = pass;

	if (ipv6 == true)
	{
		qsc_ipinfo_ipv6_address address = { 0U };

		address.ipv6[QSC_IPINFO_IPV6_BYTELEN - 1U] = 1U;
		status = satp_client_connect_ipv6(&key, &address, SATP_SERVER_PORT, &cleanup_sender, &cleanup_receiver);
	}
	else
	{
		qsc_ipinfo_ipv4_address address = { { 127U, 0U, 0U, 1U } };

		status = satp_client_connect_ipv4(&key, &address, SATP_SERVER_PORT, &cleanup_sender, &cleanup_receiver);
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(pass, sizeof(pass));
	bytes = -1;
	eof = false;

	if (m_case.peer.connection != QSC_UNINITIALIZED_SOCKET)
	{
		bytes = recv(m_case.peer.connection, wire, sizeof(wire), MSG_DONTWAIT);
		eof = recv(m_case.peer.connection, wire, 1U, MSG_DONTWAIT) == 0;
		(void)qsc_socket_close_socket(&m_case.peer);
	}

	printf("IPv%u %s status=%u faults=%u transforms=%u sends=%u bytes=%zd eof=%d connected=%d notify=%d "
		"sequence=%llu closes=%u closed=%d disposals=%u disposed=%d outbound=%u inbound=%u\n",
		ipv6 ? 6U : 4U, fail_transform ? "transform" : "write", (unsigned int)status, m_case.faults,
		m_case.transforms, m_case.sends, bytes, (int)eof, (int)m_case.connected, (int)m_case.notify,
		(unsigned long long)m_case.sequence, m_case.closes, (int)m_case.closed, m_case.disposals,
		(int)m_case.disposed, m_case.outbound, m_case.inbound);

	return status == satp_error_authentication_failure && m_case.faults == 1U && m_case.transforms == 1U &&
		m_case.sends == (fail_transform ? 0U : 1U) && bytes == (fail_transform ? 0 : (ssize_t)SATP_HEADER_SIZE) &&
		eof && m_case.connected && m_case.notify == false && m_case.sequence == 2U && m_case.closes == 1U &&
		m_case.closed && m_case.disposals == 1U && m_case.disposed && m_case.outbound == 0U && m_case.inbound == 0U;
}

/*! \brief Reject a failed authentication transform on the IPv4 path.
 * \return True for silent automatic cleanup.
 */
static bool cleanup_ipv4_transform_test(void)
{
	return cleanup_attempt(false, true);
}

/*! \brief Reject a partial authentication write on the IPv4 path.
 * \return True for silent automatic cleanup.
 */
static bool cleanup_ipv4_write_test(void)
{
	return cleanup_attempt(false, false);
}

/*! \brief Reject a failed authentication transform on the IPv6 path.
 * \return True for silent automatic cleanup.
 */
static bool cleanup_ipv6_transform_test(void)
{
	return cleanup_attempt(true, true);
}

/*! \brief Reject a partial authentication write on the IPv6 path.
 * \return True for silent automatic cleanup.
 */
static bool cleanup_ipv6_write_test(void)
{
	return cleanup_attempt(true, false);
}

/*! \brief Run only the four TR-03 cases sequentially.
 * \return Zero for four passes, one otherwise.
 */
int main(void)
{
	unsigned int passed = 0U;

	printf("SATP TR-03 client cleanup | Linux local sockets | %s\n", SATP_CONFIG_STRING);
	satp_logger_initialize("");

	if (cleanup_ipv4_transform_test() == true)
	{
		printf("[PASS] SATP-TR-03-V4-TRANSFORM IPv4 transform failure closed silently\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-TR-03-V4-TRANSFORM IPv4 transform failure or cleanup mismatch\n");
	}

	if (cleanup_ipv4_write_test() == true)
	{
		printf("[PASS] SATP-TR-03-V4-WRITE IPv4 incomplete write closed silently\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-TR-03-V4-WRITE IPv4 incomplete write or cleanup mismatch\n");
	}

	if (cleanup_ipv6_transform_test() == true)
	{
		printf("[PASS] SATP-TR-03-V6-TRANSFORM IPv6 transform failure closed silently\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-TR-03-V6-TRANSFORM IPv6 transform failure or cleanup mismatch\n");
	}

	if (cleanup_ipv6_write_test() == true)
	{
		printf("[PASS] SATP-TR-03-V6-WRITE IPv6 incomplete write closed silently\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-TR-03-V6-WRITE IPv6 incomplete write or cleanup mismatch\n");
	}

	satp_logger_dispose();
	printf("Summary: %u passed, %u failed\n", passed, 4U - passed);

	return passed == 4U ? 0 : 1;
}
