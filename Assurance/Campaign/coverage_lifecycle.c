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

/*! \file coverage_lifecycle.c
 * \brief Native lifecycle, credential, record and isolated peer fault assurance.
 * \details GNU linker injection in this isolated Linux campaign executable only.
 * Native protocol code and dependency binaries are built unchanged.
 * Local socket pairs use synthetic credentials and real native KEX and receiver workers.
 * Optimized-build invalid-argument guards are evaluated without debug assertion aborts.
 */
#include "async.h"
#include "client.h"
#include "connections.h"
#include "kex.h"
#include "logger.h"
#include "memutils.h"
#include "server.h"
#include "scb.h"
#include "satpcredential.h"
#include "satpcipher.h"
#include "socketbase.h"
#include "socketclient.h"
#include "timestamp.h"
#include <string.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdatomic.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/*! \brief Select an injected operation in the isolated test process. */
typedef enum satppa_fault
{
	satppa_fault_none = 0, /*!< Delegate to the real allocator. */
	satppa_fault_first_alloc, /*!< Fail the first native ordinary allocation. */
	satppa_fault_second_alloc, /*!< Fail the second native ordinary allocation. */
	satppa_fault_aligned, /*!< Fail connection-state aligned allocation. */
	satppa_fault_connect, /*!< Reject the client transport connection. */
	satppa_fault_leaf, /*!< Supply a local connected transport to exercise leaf validation. */
	satppa_fault_create, /*!< Reject listening socket creation. */
	satppa_fault_bind, /*!< Reject bind after socket creation. */
	satppa_fault_listen, /*!< Reject listen after simulated bind. */
	satppa_fault_pool, /*!< Reject listener pool mutex construction. */
	satppa_fault_worker_array, /*!< Fail worker-array allocation after pool initialization. */
	satppa_fault_peer, /*!< Supply a disposable real local peer. */
	satppa_fault_server_peer /*!< Supply one disposable peer to the real listener. */
} satppa_fault;

/*! \brief Current fixture fault, set only while no workers exist. */
static satppa_fault m_fault;
/*! \brief Number of ordinary allocation calls observed during the fixture. */
static atomic_size_t m_allocations;
/*! \brief Number of native client connect-attempt calls observed. */
static size_t m_connects;
/*! \brief Owned peer endpoint for the disposable connection fixture, -1 if absent. */
static int m_peer = -1;

/*! \brief Peer behavior for isolated native receive-loop tests. */
typedef enum satppa_peer_mode
{
	satppa_peer_auth_eof = 0, /*!< End transport after receiving authentication request. */
	satppa_peer_auth_identity, /*!< Return a protected response with an incorrect server identity. */
	satppa_peer_auth_length, /*!< Return an incorrectly sized authentication header. */
	satppa_peer_auth_tag, /*!< Corrupt the authentication response tag. */
	satppa_peer_short_body, /*!< Terminate a protected record body early. */
	satppa_peer_invalid_size, /*!< Send a header declaring an invalid protected body size. */
	satppa_peer_invalid_flag, /*!< Send a complete frame with an invalid flag. */
	satppa_peer_invalid_tag, /*!< Send an altered protected record. */
	satppa_peer_close, /*!< Send a genuine protected close record. */
	satppa_peer_rx_header, /*!< Reject the client receiver header allocation. */
	satppa_peer_rx_resize, /*!< Reject client receiver record reallocation. */
	satppa_peer_rx_plain, /*!< Reject client receiver plaintext allocation. */
	satppa_peer_thread_fail /*!< Reject creation of the client receiver thread. */
} satppa_peer_mode;

/*! \brief Current disposable peer mode, immutable while threads are active. */
static satppa_peer_mode m_peer_mode;
/*! \brief Disposable server credential, immutable while peer runs. */
static satp_server_key m_peer_key;
/*! \brief Owned test peer thread. */
static pthread_t m_peer_thread;
/*! \brief Indicates successful creation of the owned peer thread. */
static bool m_peer_started;
/*! \brief Peer processed the expected request and emitted the selected fixture. */
static bool m_peer_result;
/*! \brief Native receiver completion observed by the test sender. */
static atomic_bool m_receive_done;
/*! \brief Sender observed native receiver completion before return. */
static bool m_sender_result;
/*! \brief Borrowed receiver entry; immutable until native join. */
static void (*m_receive_entry)(void*);
/*! \brief Borrowed receiver context; owned by the native client until join. */
static void* m_receive_state;

/*! \brief Run the disposable peer. \param argument Unused. \return NULL after closing its endpoint. */
static void* satppa_peer_worker(void* argument);

/*! \brief True only on the real receiver thread during the isolated peer fixture. */
static _Thread_local bool m_receiver_worker;

/*! \brief Run the real native receiver and publish completion for the test sender.
 * \param argument Unused; the immutable context is held until native join.
 */
static void satppa_receive_done(void* argument)
{
	(void)argument;
	m_receiver_worker = true;
	m_receive_entry(m_receive_state);
	m_receiver_worker = false;
	atomic_store(&m_receive_done, true);
}

/*! \brief Server-side disposable peer behavior. */
typedef enum satppa_server_peer_mode
{
	satppa_server_peer_kex_eof = 0, /*!< Close before sending any exchange request. */
	satppa_server_peer_auth_short, /*!< Send a protected application authentication record with incorrect length. */
	satppa_server_peer_auth_identity, /*!< Send protected authentication for a mismatching device identity. */
	satppa_server_peer_auth_reject, /*!< Supply valid authentication bytes rejected by the callback. */
	satppa_server_peer_short_body, /*!< Truncate a protected post-admission body. */
	satppa_server_peer_invalid_size, /*!< Declare an invalid post-admission record size. */
	satppa_server_peer_invalid_flag, /*!< Send complete frame with invalid post-admission flag. */
	satppa_server_peer_invalid_tag, /*!< Alter the post-admission authentication tag. */
	satppa_server_peer_close, /*!< Send an authenticated close after successful admission. */
	satppa_server_peer_rx_resize, /*!< Reject server post-admission record reallocation. */
	satppa_server_peer_rx_plain, /*!< Reject server post-admission plaintext allocation. */
	satppa_server_peer_accept_fail, /*!< Reject the listener accept operation. */
	satppa_server_peer_thread_fail /*!< Reject creation of the server receiver worker. */
} satppa_server_peer_mode;

/*! \brief Test-only selected server fixture; immutable until worker and peer join. */
static satppa_server_peer_mode m_server_peer_mode;
/*! \brief Tracks whether the isolated listener already accepted its only connection. */
static bool m_server_accepted;
/*! \brief Peer completion published to the simulated listener. */
static atomic_bool m_peer_done;
/*! \brief Authentication callback count; read only after native worker join. */
static size_t m_auth_count;
/*! \brief Disconnect callback count; read only after native worker join. */
static size_t m_disconnect_count;
/*! \brief Number of bounded listener polls after the single accept. */
static size_t m_server_polls;


/*! \brief Real QSC thread constructor. \param func Worker entry. \param state Borrowed context. \return Owned thread handle or zero. */
qsc_thread __real_qsc_async_thread_create(void (*func)(void*), void* state);

/*! \brief Observe native receiver completion without changing its body.
 * \param func Worker entry. \param state Borrowed worker context.
 * \return Real owned thread handle or zero.
 */
qsc_thread __wrap_qsc_async_thread_create(void (*func)(void*), void* state)
{
	if (m_fault == satppa_fault_peer || m_fault == satppa_fault_server_peer)
	{
		if ((m_fault == satppa_fault_peer && m_peer_mode == satppa_peer_thread_fail) ||
			(m_fault == satppa_fault_server_peer && m_server_peer_mode == satppa_server_peer_thread_fail))
		{
			atomic_store(&m_receive_done, true);
			return (qsc_thread)0;
		}

		m_receive_entry = func;
		m_receive_state = state;
		return __real_qsc_async_thread_create(&satppa_receive_done, NULL);
	}

	return __real_qsc_async_thread_create(func, state);
}

/*! \brief Real ordinary allocator. \param length Requested bytes. \return Owned allocation or NULL. */
void* __real_qsc_memutils_malloc(size_t length);

/*! \brief Inject one selected allocation failure. \param length Requested bytes. \return Owned allocation or NULL. */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	++m_allocations;

	if (m_receiver_worker == true &&
		((m_fault == satppa_fault_peer && m_peer_mode == satppa_peer_rx_header && length == SATP_HEADER_SIZE) ||
		(m_fault == satppa_fault_peer && m_peer_mode == satppa_peer_rx_plain && length == 1U) ||
		(m_fault == satppa_fault_server_peer && m_server_peer_mode == satppa_server_peer_rx_plain && length == 1U)))
	{
		return NULL;
	}

	if ((m_fault == satppa_fault_first_alloc && m_allocations == 1U) ||
		((m_fault == satppa_fault_second_alloc || m_fault == satppa_fault_worker_array) && m_allocations == 2U))
	{
		return NULL;
	}

	return __real_qsc_memutils_malloc(length);
}

/*! \brief Real ordinary reallocator. \param ptr Owned existing block. \param length Requested size. \return Replacement block or NULL, original retained on failure. */
void* __real_qsc_memutils_realloc(void* ptr, size_t length);

/*! \brief Inject receiver record resize failure at a selected post-admission record length.
 * \param ptr Owned existing block. \param length Requested bytes.
 * \return Real reallocation or NULL preserving the existing block.
 */
void* __wrap_qsc_memutils_realloc(void* ptr, size_t length)
{
	if (m_receiver_worker == true && length == SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U &&
		((m_fault == satppa_fault_peer && m_peer_mode == satppa_peer_rx_resize) ||
		(m_fault == satppa_fault_server_peer && m_server_peer_mode == satppa_server_peer_rx_resize)))
	{
		return NULL;
	}

	return __real_qsc_memutils_realloc(ptr, length);
}

/*! \brief Real aligned allocator. \param align Alignment in bytes. \param length Requested bytes. \return Owned allocation or NULL. */
void* __real_qsc_memutils_aligned_alloc(int32_t align, size_t length);

/*! \brief Inject aligned allocation failure. \param align Alignment in bytes. \param length Requested bytes. \return Owned allocation or NULL. */
void* __wrap_qsc_memutils_aligned_alloc(int32_t align, size_t length)
{
	if (m_fault == satppa_fault_aligned)
	{
		return NULL;
	}

	return __real_qsc_memutils_aligned_alloc(align, length);
}

/*! \brief Real pool mutex allocator. \return Owned mutex or NULL. */
qsc_mutex __real_qsc_async_mutex_create(void);

/*! \brief Reject pool mutex creation for the selected failure. \return Owned mutex or NULL. */
qsc_mutex __wrap_qsc_async_mutex_create(void)
{
	if (m_fault == satppa_fault_pool)
	{
		return NULL;
	}

	return __real_qsc_async_mutex_create();
}

/*! \brief Establish a private socket pair or reject the simulated connect.
 * \param sock Borrowed native socket descriptor receiving one endpoint.
 * \return Success for a real local connected endpoint, otherwise socket error.
 */
static qsc_socket_exceptions satppa_connect(qsc_socket* sock)
{
	int fd[2U];

	++m_connects;

	if ((m_fault == satppa_fault_leaf || m_fault == satppa_fault_peer) && socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0)
	{
		sock->connection = fd[0U];
		sock->connection_status = qsc_socket_state_connected;
		m_peer = fd[1U];

		if (m_fault == satppa_fault_peer)
		{
			m_peer_started = pthread_create(&m_peer_thread, NULL, &satppa_peer_worker, NULL) == 0;

			if (m_peer_started == false)
			{
				(void)close(fd[1U]);
				(void)qsc_socket_close_socket(sock);
				m_peer = -1;
				return qsc_socket_exception_error;
			}
		}

		return qsc_socket_exception_success;
	}

	return qsc_socket_exception_error;
}

/*! \brief Isolated IPv4 connection fixture.
 * \param sock Writable initialized native socket.
 * \param address Borrowed address; not used for external I/O.
 * \param port Requested port; not used for external I/O.
 * \return Injected error or real private connected socket.
 */
qsc_socket_exceptions __wrap_qsc_socket_client_connect_ipv4(qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port)
{
	(void)address;
	(void)port;
	return satppa_connect(sock);
}

/*! \brief Isolated IPv6 connection fixture.
 * \param sock Writable initialized native socket.
 * \param address Borrowed address; not used for external I/O.
 * \param port Requested port; not used for external I/O.
 * \return Injected error or real private connected socket.
 */
qsc_socket_exceptions __wrap_qsc_socket_client_connect_ipv6(qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port)
{
	(void)address;
	(void)port;
	return satppa_connect(sock);
}

/*! \brief Real socket creation. \param sock Writable socket. \param family Address family. \param transport Transport. \param protocol Protocol. \return Native status. */
qsc_socket_exceptions __real_qsc_socket_create(qsc_socket* sock, qsc_socket_address_families family, qsc_socket_transports transport, qsc_socket_protocols protocol);

/*! \brief Inject creation failure before binding.
 * \param sock Writable socket. \param family Address family. \param transport Transport. \param protocol Protocol.
 * \return Native status or injected error.
 */
qsc_socket_exceptions __wrap_qsc_socket_create(qsc_socket* sock, qsc_socket_address_families family, qsc_socket_transports transport, qsc_socket_protocols protocol)
{
	if (m_fault == satppa_fault_create)
	{
		return qsc_socket_exception_error;
	}

	return __real_qsc_socket_create(sock, family, transport, protocol);
}

/*! \brief Isolated IPv4 bind result; no listener is exposed to the network.
 * \param sock Borrowed socket. \param address Borrowed address. \param port Requested port.
 * \return Injected bind error or simulated success.
 */
qsc_socket_exceptions __wrap_qsc_socket_bind_ipv4(qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port)
{
	(void)sock;
	(void)address;
	(void)port;
	return m_fault == satppa_fault_bind ? qsc_socket_exception_error : qsc_socket_exception_success;
}

/*! \brief Isolated IPv6 bind result; no listener is exposed to the network.
 * \param sock Borrowed socket. \param address Borrowed address. \param port Requested port.
 * \return Injected bind error or simulated success.
 */
qsc_socket_exceptions __wrap_qsc_socket_bind_ipv6(qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port)
{
	(void)sock;
	(void)address;
	(void)port;
	return m_fault == satppa_fault_bind ? qsc_socket_exception_error : qsc_socket_exception_success;
}

/*! \brief Isolated listen result before deliberately failed pool setup.
 * \param sock Borrowed socket. \param backlog Requested backlog.
 * \return Injected listen error or simulated success.
 */
qsc_socket_exceptions __wrap_qsc_socket_listen(const qsc_socket* sock, int32_t backlog)
{
	(void)sock;
	(void)backlog;
	return m_fault == satppa_fault_listen ? qsc_socket_exception_error : qsc_socket_exception_success;
}

/*! \brief Callback that must never be reached on these pre-admission paths.
 * \param cns Borrowed connection; not accessed.
 */
static void satppa_no_send(satp_connection_state* cns)
{
	(void)cns;
	abort();
}

/*! \brief Callback that must never be reached on these pre-admission paths.
 * \param cns Borrowed connection; not accessed.
 * \param msg Borrowed message; not accessed.
 * \param length Message bytes.
 */
static void satppa_no_receive(satp_connection_state* cns, const uint8_t* msg, size_t length)
{
	(void)cns;
	(void)msg;
	(void)length;
	abort();
}

/*! \brief Callback that must never be reached on these pre-admission paths.
 * \param cns Borrowed connection; not accessed.
 * \param msg Borrowed message; not accessed.
 * \param length Message bytes.
 * \return Never returns.
 */
static bool satppa_no_auth(satp_connection_state* cns, const uint8_t* msg, size_t length)
{
	(void)cns;
	(void)msg;
	(void)length;
	abort();
}

/*! \brief Run one native client startup fault in one address family.
 * \param ipv6 Select IPv6 rather than IPv4.
 * \param fault Selected isolated dependency failure.
 * \param exhausted Force an out-of-range key index instead of an erased leaf.
 * \param expected Exact terminal status.
 * \return True when expected status, connection count and peer closure agree.
 */
static bool satppa_client_failure(bool ipv6, satppa_fault fault, bool exhausted, satp_errors expected)
{
	satp_device_key key = { 0U };
	qsc_ipinfo_ipv4_address ip4 = qsc_ipinfo_ipv4_address_loopback();
	qsc_ipinfo_ipv6_address ip6 = qsc_ipinfo_ipv6_address_loopback();
	uint8_t pass[SATP_HASH_SIZE] = { 0U };
	satp_errors result;
	bool res;

	key.expiration = UINT64_MAX;
	key.spass = pass;

	if (exhausted == true)
	{
		key.kid[SATP_DID_SIZE] = UINT8_MAX;
	}

	m_allocations = 0U;
	m_connects = 0U;
	m_fault = fault;

	if (ipv6 == true)
	{
		result = satp_client_connect_ipv6(&key, &ip6, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive);
	}
	else
	{
		result = satp_client_connect_ipv4(&key, &ip4, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive);
	}

	m_fault = satppa_fault_none;
	res = result == expected && m_connects == ((fault == satppa_fault_connect || fault == satppa_fault_leaf) ? 1U : 0U);

	if (m_peer != -1)
	{
		uint8_t buf[SATP_HEADER_SIZE + 1U];
		struct timeval deadline = { 2, 0 };

		(void)setsockopt(m_peer, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof(deadline));
		/* Consume the one optional public close record; require EOF thereafter. */
		for (size_t i = 0U; i < sizeof(buf) + 1U; ++i)
		{
			ssize_t count;

			count = recv(m_peer, buf, sizeof(buf), 0);

			if (count <= 0)
			{
				res = res && count == 0;
				break;
			}

			if (i == sizeof(buf))
			{
				res = false;
			}
		}

		(void)close(m_peer);
		m_peer = -1;
	}

	if (res == false)
	{
		printf("  client family IPv%d, fault %d, expected %d, actual %d, connects %zu\n",
			ipv6 ? 6 : 4, (int)fault, (int)expected, (int)result, m_connects);
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	return res;
}

/*! \brief Execute a fault against both native address-family entry points.
 * \param fault Selected fault. \param exhausted Select exhausted leaf.
 * \param expected Required terminal status.
 * \return True when both address families pass.
 */
static bool satppa_client_pair(satppa_fault fault, bool exhausted, satp_errors expected)
{
	bool ipv4;
	bool ipv6;

	ipv4 = satppa_client_failure(false, fault, exhausted, expected);
	ipv6 = satppa_client_failure(true, fault, exhausted, expected);
	return ipv4 && ipv6;
}

/*! \brief Run one simulated listener startup failure with actual native cleanup.
 * \param ipv6 Select IPv6 instead of IPv4.
 * \param fault Selected failure before accept.
 * \param expected Required native status.
 * \return True if the listener fails and no partially initialized pool survives.
 */
static bool satppa_server_failure(bool ipv6, satppa_fault fault, satp_errors expected)
{
	satp_server_key key = { 0U };
	satp_errors result;
	bool res;

	key.expiration = UINT64_MAX;
	m_allocations = 0U;
	m_fault = fault;

	if (ipv6 == true)
	{
		result = satp_server_start_ipv6(&key, &satppa_no_receive, NULL, &satppa_no_auth);
	}
	else
	{
		result = satp_server_start_ipv4(&key, &satppa_no_receive, NULL, &satppa_no_auth);
	}

	m_fault = satppa_fault_none;
	res = result == expected && satp_connections_size() == 0U;

	if (res == false)
	{
		printf("  server family IPv%d, fault %d, expected %d, actual %d, pool count %zu\n",
			ipv6 ? 6 : 4, (int)fault, (int)expected, (int)result, satp_connections_size());
	}

	return res;
}

/*! \brief Exercise one pre-accept fault against both listener entry points.
 * \param fault Selected failure. \param expected Required terminal status.
 * \return True when both address families pass.
 */
static bool satppa_server_pair(satppa_fault fault, satp_errors expected)
{
	bool ipv4;
	bool ipv6;

	ipv4 = satppa_server_failure(false, fault, expected);
	ipv6 = satppa_server_failure(true, fault, expected);
	return ipv4 && ipv6;
}

/*! \brief First client allocation failure. \return True when every native entry point rejects the fault. */
static bool satppa_client_first(void)
{
	return satppa_client_pair(satppa_fault_first_alloc, false, satp_error_allocation_failure);
}

/*! \brief Second client allocation failure. \return True when every native entry point rejects the fault. */
static bool satppa_client_second(void)
{
	return satppa_client_pair(satppa_fault_second_alloc, false, satp_error_allocation_failure);
}

/*! \brief Aligned client connection allocation failure. \return True when every native entry point rejects the fault. */
static bool satppa_client_aligned(void)
{
	return satppa_client_pair(satppa_fault_aligned, false, satp_error_allocation_failure);
}

/*! \brief Client transport connection failure. \return True when every native entry point rejects the fault. */
static bool satppa_client_transport(void)
{
	return satppa_client_pair(satppa_fault_connect, false, satp_error_connection_failure);
}

/*! \brief Client erased leaf rejection after connection. \return True when every native entry point rejects the fault. */
static bool satppa_client_erased(void)
{
	return satppa_client_pair(satppa_fault_leaf, false, satp_error_invalid_input);
}

/*! \brief Client exhausted leaf index rejection after connection. \return True when every native entry point rejects the fault. */
static bool satppa_client_exhausted(void)
{
	return satppa_client_pair(satppa_fault_leaf, true, satp_error_invalid_input);
}

/*! \brief Listener socket creation failure. \return True when every native entry point rejects the fault. */
static bool satppa_server_create(void)
{
	return satppa_server_pair(satppa_fault_create, satp_error_connection_failure);
}

/*! \brief Listener bind failure. \return True when every native entry point rejects the fault. */
static bool satppa_server_bind(void)
{
	return satppa_server_pair(satppa_fault_bind, satp_error_connection_failure);
}

/*! \brief Listener listen failure. \return True when every native entry point rejects the fault. */
static bool satppa_server_listen(void)
{
	return satppa_server_pair(satppa_fault_listen, satp_error_listener_fail);
}

/*! \brief Listener pool mutex allocation failure. \return True when every native entry point rejects the fault. */
static bool satppa_server_pool(void)
{
	return satppa_server_pair(satppa_fault_pool, satp_error_allocation_failure);
}

/*! \brief Listener worker-array allocation failure. \return True when every native entry point rejects the fault. */
static bool satppa_server_workers(void)
{
	return satppa_server_pair(satppa_fault_worker_array, satp_error_allocation_failure);
}

/*! \brief Test native key-exchange rejection with disposable local input.
 * \param expired Select an expired server credential.
 * \param wrongscope Select an identity outside the server scope.
 * \param exhausted Select an out-of-range leaf index.
 * \param expected Expected terminal error code.
 * \return True when rejection clears candidate identity and exchange material.
 */
static bool satppa_server_reject(bool expired, bool wrongscope, bool exhausted, satp_errors expected)
{
	satp_kex_server_state kex = { 0U };
	satp_connection_state cns = { 0U };
	qsc_socket peer = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_KID_SIZE + SATP_STOK_SIZE] = { 0U };
	uint8_t identity[SATP_DID_SIZE] = { 0xA5U };
	uint8_t response[SATP_HEADER_SIZE + SATP_ERROR_MESSAGE_SIZE] = { 0U };
	int fd[2U];
	bool res;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		return false;
	}

	cns.target.connection = fd[0U];
	cns.target.connection_status = qsc_socket_state_connected;
	peer.connection = fd[1U];
	peer.connection_status = qsc_socket_state_connected;
	kex.expiration = expired ? 0U : UINT64_MAX;
	kex.sdk[0U] = 0xA5U;
	kex.sid[0U] = wrongscope ? 1U : 0U;
	packet.pmessage = wire + SATP_HEADER_SIZE;
	packet.pmessage[SATP_DID_SIZE] = exhausted ? UINT8_MAX : 0U;
	satp_packet_header_create(&packet, satp_flag_connect_request, 0U, SATP_KID_SIZE + SATP_STOK_SIZE);
	satp_packet_header_serialize(&packet, wire);
	res = qsc_socket_send_all(&peer, wire, sizeof(wire), qsc_socket_send_flag_none) == sizeof(wire);

	if (res == true)
	{
		res = satp_kex_server_key_exchange_bound(&kex, &cns, identity) == expected &&
			qsc_memutils_zeroed(identity, sizeof(identity)) == true && qsc_memutils_zeroed(kex.sdk, sizeof(kex.sdk)) == true &&
			kex.expiration == 0U && cns.exflag != satp_flag_session_established &&
			qsc_socket_receive_all(&peer, response, sizeof(response), qsc_socket_receive_flag_none) == sizeof(response) &&
			response[SATP_HEADER_SIZE] == (uint8_t)expected;
	}

	(void)qsc_socket_close_socket(&cns.target);
	(void)qsc_socket_close_socket(&peer);
	return res;
}

/*! \brief Reject an expired server credential during native exchange.
 * \return True on state clearing and exact rejection.
 */
static bool satppa_kex_expired(void)
{
	return satppa_server_reject(true, false, false, satp_error_key_expired);
}

/*! \brief Reject a request outside the native server identity scope.
 * \return True on state clearing and exact rejection.
 */
static bool satppa_kex_scope(void)
{
	return satppa_server_reject(false, true, false, satp_error_key_not_recognized);
}

/*! \brief Reject an exhausted leaf during native exchange.
 * \return True on state clearing and exact rejection.
 */
static bool satppa_kex_exhausted(void)
{
	return satppa_server_reject(false, false, true, satp_error_key_expired);
}

/*! \brief Check invalid arguments and invalid channel state before any cipher call.
 * \return True when all errors preserve sequence state and rejected output length.
 */
static bool satppa_record_guards(void)
{
	satp_connection_state state = { 0U };
	satp_network_packet pkt = { 0U };
	uint8_t body[SATP_MACTAG_SIZE + 1U] = { 0U };
	uint8_t msg[1U] = { 0U };
	size_t length;
	bool res;

	pkt.pmessage = body;
	satp_packet_header_create(&pkt, satp_flag_encrypted_message, 1U, sizeof(body));
	length = 100U;
	res = satp_decrypt_packet(NULL, &pkt, msg, &length) == satp_error_invalid_input && length == 0U &&
		satp_decrypt_packet(&state, NULL, msg, &length) == satp_error_invalid_input &&
		satp_decrypt_packet(&state, &pkt, NULL, &length) == satp_error_invalid_input &&
		satp_decrypt_packet(&state, &pkt, msg, NULL) == satp_error_invalid_input &&
		satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_channel_down &&
		satp_encrypt_packet(NULL, msg, sizeof(msg), &pkt) == satp_error_invalid_input &&
		satp_encrypt_packet(&state, NULL, sizeof(msg), &pkt) == satp_error_invalid_input &&
		satp_encrypt_packet(&state, msg, sizeof(msg), NULL) == satp_error_invalid_input &&
		satp_encrypt_packet(&state, msg, 0U, &pkt) == satp_error_invalid_input &&
		satp_encrypt_packet(&state, msg, SATP_PLAINTEXT_MAX + 1U, &pkt) == satp_error_invalid_input &&
		satp_encrypt_packet(&state, msg, sizeof(msg), &pkt) == satp_error_channel_down;
	state.exflag = satp_flag_session_established;
	state.txseq = UINT64_MAX;
	state.rxseq = UINT64_MAX;
	res = res && satp_encrypt_packet(&state, msg, sizeof(msg), &pkt) == satp_error_unsequenced &&
		satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_unsequenced;
	state.rxseq = 0U;
	pkt.sequence = 2U;
	res = res && satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_unsequenced;
	pkt.sequence = 1U;
	pkt.flag = satp_flag_connect_request;
	res = res && satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_invalid_request;
	pkt.flag = satp_flag_encrypted_message;
	pkt.utctime = 0U;
	res = res && satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_packet_expired;
	satp_packet_set_utc_time(&pkt);
	pkt.msglen = SATP_MACTAG_SIZE;
	res = res && satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_receive_failure;
	pkt.msglen = SATP_MESSAGE_MAX + 1U;
	res = res && satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_receive_failure;
	pkt.pmessage = NULL;
	res = res && satp_decrypt_packet(&state, &pkt, msg, &length) == satp_error_invalid_input &&
		satp_encrypt_packet(&state, msg, sizeof(msg), &pkt) == satp_error_invalid_input;

	return res && length == 0U && state.rxseq == 0U && state.txseq == UINT64_MAX;
}

/*! \brief Reject malformed checked frame arguments without altering destination state.
 * \return True if the API rejects all invalid capacities and missing buffers.
 */
static bool satppa_checked_guards(void)
{
	satp_network_packet packet = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + 1U] = { 0U };
	uint8_t body[1U] = { 0xA5U };
	size_t written = 99U;
	bool res;

	packet.pmessage = body;
	satp_packet_header_create(&packet, satp_flag_encrypted_message, 1U, 1U);
	res = satp_packet_to_stream_checked(NULL, wire, sizeof(wire), &written) == false && written == 0U &&
		satp_packet_to_stream_checked(&packet, NULL, sizeof(wire), &written) == false &&
		satp_packet_to_stream_checked(&packet, wire, sizeof(wire), NULL) == false &&
		satp_packet_to_stream_checked(&packet, wire, SATP_HEADER_SIZE, &written) == false &&
		satp_packet_to_stream_checked(&packet, wire, sizeof(wire), &written) == true;
	packet.pmessage = NULL;
	res = res && satp_packet_to_stream_checked(&packet, wire, sizeof(wire), &written) == false &&
		satp_stream_to_packet_checked(wire, sizeof(wire), &packet, 1U) == false &&
		satp_stream_to_packet_checked(NULL, sizeof(wire), &packet, 1U) == false &&
		satp_stream_to_packet_checked(wire, sizeof(wire), NULL, 1U) == false &&
		satp_stream_to_packet_checked(wire, SATP_HEADER_SIZE - 1U, &packet, 1U) == false;
	packet.pmessage = body;
	packet.msglen = SATP_MESSAGE_MAX + 1U;
	satp_packet_header_serialize(&packet, wire);
	res = res && satp_packet_to_stream_checked(&packet, wire, sizeof(wire), &written) == false &&
		satp_stream_to_packet_checked(wire, sizeof(wire), &packet, 1U) == false &&
		body[0U] == 0xA5U;
	return res;
}

/*! \brief Verify legacy serialization rejects missing buffers without modifying valid objects.
 * \return True when each valid destination retains its sentinel.
 * \note These are optimized-build guards, not debug-assert death tests.
 */
static bool satppa_legacy_guards(void)
{
	satp_device_key device = { 0U };
	satp_master_key master = { 0U };
	satp_server_key server = { 0U };
	uint8_t dbytes[SATP_DKEY_ENCODED_SIZE] = { 0xA5U };
	uint8_t mbytes[SATP_MKEY_ENCODED_SIZE] = { 0xA5U };
	uint8_t sbytes[SATP_SKEY_ENCODED_SIZE] = { 0xA5U };
	uint8_t key[SATP_DKEY_SIZE] = { 0xA5U };
	uint8_t kid[SATP_KID_SIZE] = { 0U };
	bool res;

	device.expiration = 19U;
	master.expiration = 19U;
	server.expiration = 19U;
	satp_deserialize_device_key(NULL, dbytes);
	satp_deserialize_device_key(&device, NULL);
	satp_serialize_device_key(NULL, &device);
	satp_serialize_device_key(dbytes, NULL);
	satp_deserialize_master_key(NULL, mbytes);
	satp_deserialize_master_key(&master, NULL);
	satp_serialize_master_key(NULL, &master);
	satp_serialize_master_key(mbytes, NULL);
	satp_deserialize_server_key(NULL, sbytes);
	satp_deserialize_server_key(&server, NULL);
	satp_serialize_server_key(NULL, &server);
	satp_serialize_server_key(sbytes, NULL);
	res = device.expiration == 19U && master.expiration == 19U && server.expiration == 19U &&
		dbytes[0U] == 0xA5U && mbytes[0U] == 0xA5U && sbytes[0U] == 0xA5U &&
		satp_increment_device_key(NULL) == false && satp_extract_device_key(NULL, server.sdk, kid) == false &&
		satp_extract_device_key(key, NULL, kid) == false && satp_extract_device_key(key, server.sdk, NULL) == false &&
		key[0U] == 0xA5U;
	return res;
}

/*! \brief Verify invalid issuance arguments, scope and expiry clear destination credentials.
 * \return True when all checked issuers reject and legacy issuance leaves no credential.
 */
static bool satppa_issuance_guards(void)
{
	satp_master_key master = { 0U };
	satp_server_key server = { 0U };
	satp_device_key device = { 0U };
	uint8_t identity[SATP_DID_SIZE] = { 0U };
	bool res;

	res = satp_generate_master_key(NULL, identity) == false &&
		satp_generate_master_key(&master, NULL) == false && master.expiration == 0U &&
		satp_generate_server_key(NULL, &master, identity) == false &&
		satp_generate_server_key(&server, NULL, identity) == false &&
		satp_generate_server_key(&server, &master, NULL) == false &&
		satp_generate_server_key(&server, &master, identity) == false && server.expiration == 0U;
	master.expiration = UINT64_MAX;
	master.mid[0U] = 1U;
	res = res && satp_generate_server_key(&server, &master, identity) == false && server.expiration == 0U &&
		satp_generate_device_key_checked(NULL, &server, identity) == false &&
		satp_generate_device_key_checked(&device, NULL, identity) == false &&
		satp_generate_device_key_checked(&device, &server, NULL) == false &&
		satp_generate_device_key_checked(&device, &server, identity) == false;
	server.expiration = UINT64_MAX;
	server.sid[0U] = 1U;
	device.expiration = UINT64_MAX;
	satp_generate_device_key(&device, &server, identity);
	return res && device.expiration == 0U && device.spass == NULL &&
		qsc_memutils_zeroed(device.ktree, sizeof(device.ktree)) == true;
}

/*! \brief Check zero-length, missing-buffer and oversized legacy packet boundaries.
 * \return True when accepted empty packets round-trip and rejected metadata is reset safely.
 */
static bool satppa_legacy_frames(void)
{
	satp_network_packet packet = { 0U };
	satp_network_packet decoded = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + 1U] = { 0U };
	uint8_t body = 0xA5U;
	bool res;

	satp_packet_header_create(NULL, satp_flag_none, 0U, 0U);
	satp_packet_set_utc_time(NULL);
	satp_packet_header_serialize(NULL, wire);
	satp_packet_header_serialize(&packet, NULL);
	satp_packet_header_deserialize(NULL, &packet);
	satp_packet_header_deserialize(wire, NULL);
	satp_packet_clear(NULL);
	satp_packet_error_message(NULL, satp_error_invalid_input);
	satp_packet_header_create(&packet, satp_flag_encrypted_message, 1U, 0U);
	res = satp_packet_to_stream(NULL, wire) == 0U && satp_packet_to_stream(&packet, NULL) == 0U &&
		satp_packet_to_stream(&packet, wire) == SATP_HEADER_SIZE;
	satp_stream_to_packet(wire, &decoded);
	res = res && decoded.msglen == 0U && decoded.sequence == 1U &&
		satp_packet_time_valid(NULL) == false &&
		satp_packet_header_validate(NULL, satp_flag_none, 0U, 0U) == satp_error_invalid_input;
	satp_stream_to_packet(NULL, &decoded);
	satp_stream_to_packet(wire, NULL);
	packet.msglen = 1U;
	res = res && satp_packet_to_stream(&packet, wire) == 0U;
	satp_packet_header_serialize(&packet, wire);
	satp_stream_to_packet(wire, &decoded);
	res = res && decoded.flag == satp_flag_none && decoded.sequence == 0U;
	packet.pmessage = &body;
	packet.msglen = SATP_MESSAGE_MAX + 1U;
	res = res && satp_packet_to_stream(&packet, wire) == 0U;
	satp_packet_header_serialize(&packet, wire);
	decoded.pmessage = &body;
	satp_stream_to_packet(wire, &decoded);
	res = res && decoded.msglen == 0U && body == 0xA5U;
	satp_packet_clear(&packet);
	res = res && packet.msglen == 0U && body == 0xA5U;
	satp_packet_clear(&packet);
	packet.pmessage = NULL;
	satp_packet_clear(&packet);
	return res;
}

/*! \brief Verify invalid client and listener initialization arguments never create sockets.
 * \return True when both address families give exact errors without callback invocation.
 */
static bool satppa_entry_guards(void)
{
	satp_device_key key = { 0U };
	satp_server_key server = { 0U };
	qsc_ipinfo_ipv4_address ip4 = qsc_ipinfo_ipv4_address_loopback();
	qsc_ipinfo_ipv6_address ip6 = qsc_ipinfo_ipv6_address_loopback();
	uint8_t pass[SATP_HASH_SIZE] = { 0U };
	bool res;

	m_connects = 0U;
	res = satp_client_connect_ipv4(&key, &ip4, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_key_expired &&
		satp_client_connect_ipv6(&key, &ip6, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_key_expired;
	key.expiration = UINT64_MAX;
	res = res && satp_client_connect_ipv4(NULL, &ip4, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv4(&key, &ip4, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv6(NULL, &ip6, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv6(&key, &ip6, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input;
	key.spass = pass;
	res = res && satp_client_connect_ipv4(&key, NULL, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv4(&key, &ip4, SATP_SERVER_PORT, NULL, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv4(&key, &ip4, SATP_SERVER_PORT, &satppa_no_send, NULL) == satp_error_invalid_input &&
		satp_client_connect_ipv4(&key, &ip4, 0U, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv6(&key, NULL, SATP_SERVER_PORT, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv6(&key, &ip6, SATP_SERVER_PORT, NULL, &satppa_no_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv6(&key, &ip6, SATP_SERVER_PORT, &satppa_no_send, NULL) == satp_error_invalid_input &&
		satp_client_connect_ipv6(&key, &ip6, 0U, &satppa_no_send, &satppa_no_receive) == satp_error_invalid_input;
	res = res && satp_server_start_ipv4(NULL, &satppa_no_receive, NULL, &satppa_no_auth) == satp_error_invalid_input &&
		satp_server_start_ipv4(&server, NULL, NULL, &satppa_no_auth) == satp_error_invalid_input &&
		satp_server_start_ipv4(&server, &satppa_no_receive, NULL, NULL) == satp_error_invalid_input &&
		satp_server_start_ipv4(&server, &satppa_no_receive, NULL, &satppa_no_auth) == satp_error_key_expired &&
		satp_server_start_ipv6(NULL, &satppa_no_receive, NULL, &satppa_no_auth) == satp_error_invalid_input &&
		satp_server_start_ipv6(&server, NULL, NULL, &satppa_no_auth) == satp_error_invalid_input &&
		satp_server_start_ipv6(&server, &satppa_no_receive, NULL, NULL) == satp_error_invalid_input &&
		satp_server_start_ipv6(&server, &satppa_no_receive, NULL, &satppa_no_auth) == satp_error_key_expired;
	return res && m_connects == 0U;
}

/*! \brief Reject invalid protected error records before decrypting or changing sequence.
 * \return True when all malformed metadata is rejected without consuming a record.
 */
static bool satppa_error_guards(void)
{
	satp_connection_state state = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U] = { 0U };
	satp_errors err;
	bool res;

	packet.pmessage = wire + SATP_HEADER_SIZE;
	satp_packet_header_create(&packet, satp_flag_error_condition, 1U, SATP_MACTAG_SIZE + 1U);
	satp_packet_header_serialize(&packet, wire);
	res = satp_decrypt_error_message(&err, NULL, wire) == false && err == satp_error_invalid_input &&
		satp_decrypt_error_message(&err, &state, NULL) == false &&
		satp_decrypt_error_message(&err, &state, wire) == false;
	state.exflag = satp_flag_session_established;
	state.rxseq = UINT64_MAX;
	res = res && satp_decrypt_error_message(&err, &state, wire) == false;
	state.rxseq = 0U;
	packet.flag = satp_flag_encrypted_message;
	satp_packet_header_serialize(&packet, wire);
	res = res && satp_decrypt_error_message(&err, &state, wire) == false;
	packet.flag = satp_flag_error_condition;
	packet.msglen = 0U;
	satp_packet_header_serialize(&packet, wire);
	res = res && satp_decrypt_error_message(&err, &state, wire) == false;
	packet.msglen = SATP_MACTAG_SIZE + 1U;
	packet.utctime = 0U;
	satp_packet_header_serialize(&packet, wire);
	res = res && satp_decrypt_error_message(&err, &state, wire) == false;
	return res && state.rxseq == 0U;
}

/*! \brief Verify unsupported cipher arguments never reach the selected primitive.
 * \return True when each rejected argument preserves the output sentinel.
 */
static bool satppa_cipher_guards(void)
{
	satp_cipher_state state = { 0U };
	uint8_t output[SATP_MACTAG_SIZE + 1U] = { 0xA5U };
	uint8_t input[SATP_MACTAG_SIZE + 1U] = { 0U };
	uint8_t header[SATP_HEADER_SIZE] = { 0U };
	bool res;

	res = satp_cipher_record_transform(NULL, output, input, 1U, header) == false &&
		satp_cipher_record_transform(&state, NULL, input, 1U, header) == false &&
		satp_cipher_record_transform(&state, output, NULL, 1U, header) == false &&
		satp_cipher_record_transform(&state, output, input, 1U, NULL) == false &&
		satp_cipher_record_transform(&state, output, input, 0U, header) == false &&
		satp_cipher_record_transform(&state, output, input, SATP_PLAINTEXT_MAX + 1U, header) == false;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	satp_cipher_keyparams params = { 0U };
	uint8_t key[SATP_SKEY_SIZE] = { 0U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0U };

	satp_cipher_initialize(NULL, &params, true);
	satp_cipher_dispose(NULL);
	satp_cipher_initialize(&state, NULL, true);
	satp_cipher_initialize(&state, &params, true);
	params.key = key;
	satp_cipher_initialize(&state, &params, true);
	params.nonce = nonce;
	satp_cipher_initialize(&state, &params, true);
	params.keylen = sizeof(key);
	satp_cipher_initialize(&state, &params, true);
	res = res && state.initialized == false &&
		satp_cipher_record_transform(&state, output, input, 1U, header) == false;
	satp_cipher_dispose(&state);
#endif
	return res && output[0U] == 0xA5U;
}

/*! \brief Verify passphrase and verifier invalid arguments and alternate supported seed size.
 * \return True on exact rejection, cleared outputs, and 64-byte verifier agreement.
 */
static bool satppa_passphrase_guards(void)
{
	uint8_t hash[SATP_HASH_SIZE] = { 0xA5U };
	char pass[QSC_SCB_512_SEED_SIZE] = { 0x41 };
	bool res;

	res = satp_server_passphrase_generate_checked(NULL, sizeof(pass)) == false &&
		satp_server_passphrase_generate_checked(pass, 0U) == false &&
		satp_server_passphrase_hash_generate_checked(NULL, pass, sizeof(pass)) == false &&
		satp_server_passphrase_hash_generate_checked(hash, NULL, sizeof(pass)) == false &&
		qsc_memutils_zeroed(hash, sizeof(hash)) == true &&
		satp_server_passphrase_hash_verify(NULL, pass, sizeof(pass)) == false &&
		satp_server_passphrase_hash_generate_checked(hash, pass, sizeof(pass)) == true &&
		satp_server_passphrase_hash_verify(hash, pass, sizeof(pass)) == true;
	qsc_memutils_secure_erase(hash, sizeof(hash));
	qsc_memutils_secure_erase(pass, sizeof(pass));
	return res;
}

/*! \brief Exercise pool validation and shutdown of a real reserved socket pair.
 * \return True when shutdown wakes the peer and final worker release returns the slot.
 */
static bool satppa_pool_shutdown(void)
{
	satp_connection_state* slot;
	satp_connection_state* unconnected;
	uint8_t byte;
	int fd[2U];
	bool res;

	satp_connections_clear();
	satp_connections_reset(0U);
	satp_connections_shutdown_active();
	satp_connections_close_reset(0U);
	res = satp_connections_initialize(0U) == false && satp_connections_initialize(SIZE_MAX) == false;
	if (satp_connections_initialize(2U) == false)
	{
		return false;
	}
	slot = satp_connections_next();
	if (slot == NULL || socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		satp_connections_reset(0U);
		satp_connections_dispose();
		return false;
	}
	slot->target.connection = fd[0U];
	slot->target.connection_status = qsc_socket_state_connected;
	satp_connections_dispose();
	res = res && satp_connections_size() == 2U;
	satp_connections_close_reset(2U);
	satp_connections_close_reset(1U);
	unconnected = satp_connections_next();
	res = res && unconnected != NULL && unconnected->target.connection == QSC_UNINITIALIZED_SOCKET;
	satp_connections_shutdown_active();
	satp_connections_reset(1U);
	res = res && recv(fd[1U], &byte, 1U, MSG_DONTWAIT) == 0;
	satp_connections_close_reset(slot->cid);
	res = res && satp_connections_available() == 2U && satp_connections_active(0U) == false;
	(void)close(fd[1U]);
	satp_connections_dispose();
	return res && satp_connections_size() == 0U;
}

/*! \brief Check logger boundaries in a unique temporary directory, never a user log.
 * \return True when paths, disabled mode, null input and excessive records are handled.
 */
static bool satppa_logger_boundaries(void)
{
	char dir[] = "/tmp/satp-pa-log-XXXXXX";
	char path[QSC_SYSTEM_MAX_PATH] = { 0U };
	char oversized[QSC_SYSTEM_MAX_PATH + SATP_LOGGING_MESSAGE_MAX + 1U] = { 0U };
	char output[64U] = { 0x41 };
	bool res;

	if (mkdtemp(dir) == NULL)
	{
		return false;
	}
	(void)snprintf(path, sizeof(path), "%s/log.txt", dir);
	qsc_memutils_set_value(oversized, sizeof(oversized) - 1U, (uint8_t)'A');
	satp_logger_initialize(path);
	res = satp_logger_exists() && satp_logger_write("SATP isolated coverage fixture");
	satp_logger_print();
	satp_logger_initialize(path);
	res = res && satp_logger_exists();
	satp_logger_read(NULL, sizeof(output));
	satp_logger_read(output, 0U);
	res = res && output[0U] == 'A' && satp_logger_write(NULL) == false &&
		satp_logger_write("") == false && satp_logger_write(oversized) == false;
	satp_log_error((satp_messages)UINT32_MAX, qsc_socket_exception_error, "invalid");
	satp_log_error(satp_messages_system_message, qsc_socket_exception_error, NULL);
	satp_log_system_error((satp_errors)UINT32_MAX);
	satp_log_message((satp_messages)UINT32_MAX);
	satp_log_write((satp_messages)UINT32_MAX, "invalid");
	satp_log_write(satp_messages_system_message, NULL);
	satp_log_write(satp_messages_system_message, oversized);
	satp_logger_initialize(oversized);
	res = res && satp_logger_exists() == false;
	(void)snprintf(path, sizeof(path), "%s/missing/log.txt", dir);
	satp_logger_initialize(path);
	res = res && satp_logger_exists() == false;
	satp_logger_reset();
	satp_logger_read(output, sizeof(output));
	res = res && qsc_memutils_zeroed(output, sizeof(output)) == true;
	satp_logger_print();
	satp_logger_release();
	satp_logger_dispose();
	(void)snprintf(path, sizeof(path), "%s/log.txt", dir);
	res = unlink(path) == 0 && res;
	res = rmdir(dir) == 0 && res;
	satp_logger_initialize("");
	return res;
}

/*! \brief Reject disconnected or invalid legacy socket and exchange operations.
 * \return True when no null or disconnected endpoint can establish a session.
 */
static bool satppa_disconnected_guards(void)
{
	qsc_socket sock = { 0U };
	satp_connection_state state = { 0U };
	satp_kex_client_state client = { 0U };
	satp_kex_server_state server = { 0U };
	uint8_t did[SATP_DID_SIZE] = { 0xA5U };
	bool res;

	sock.connection = QSC_UNINITIALIZED_SOCKET;
	state.target.connection = QSC_UNINITIALIZED_SOCKET;
	satp_client_send_error(NULL, satp_error_invalid_input);
	satp_client_send_error(&sock, satp_error_invalid_input);
	satp_send_network_error(NULL, satp_error_invalid_input);
	satp_send_network_error(&sock, satp_error_invalid_input);
	satp_connection_close(NULL, satp_error_none, false);
	satp_connection_dispose(NULL);
	res = satp_kex_client_key_exchange(NULL, &state) == satp_error_invalid_input &&
		satp_kex_client_key_exchange(&client, NULL) == satp_error_invalid_input &&
		satp_kex_server_key_exchange_bound(NULL, &state, did) == satp_error_invalid_input &&
		qsc_memutils_zeroed(did, sizeof(did)) == true &&
		satp_kex_server_key_exchange_bound(&server, NULL, did) == satp_error_invalid_input &&
		satp_kex_server_key_exchange_bound(&server, &state, NULL) == satp_error_invalid_input &&
		satp_kex_server_key_exchange(NULL, &state) == satp_error_invalid_input &&
		satp_kex_client_key_exchange(&client, &state) == satp_error_key_expired;
	return res;
}

/*! \brief Enable an injected local clock only for a deterministic boundary test. */
static bool m_clock_override;
/*! \brief Selected synthetic epoch value; never used by the live test harness. */
static uint64_t m_clock_value;

/*! \brief Read the real dependency UTC clock. \return UTC seconds. */
uint64_t __real_qsc_timestamp_datetime_utc(void);
/*! \brief Read the real dependency epoch clock. \return Epoch seconds. */
uint64_t __real_qsc_timestamp_epochtime_seconds(void);

/*! \brief Inject the selected UTC time for native packet validation. \return UTC seconds. */
uint64_t __wrap_qsc_timestamp_datetime_utc(void)
{
	return m_clock_override == true ? m_clock_value : __real_qsc_timestamp_datetime_utc();
}

/*! \brief Inject the selected epoch time for credential validation. \return Epoch seconds. */
uint64_t __wrap_qsc_timestamp_epochtime_seconds(void)
{
	return m_clock_override == true ? m_clock_value : __real_qsc_timestamp_epochtime_seconds();
}

/*! \brief Reject unavailable or overflowing time before issuance or packet arithmetic.
 * \return True on exact rejection and valid inclusive packet freshness boundaries.
 */
static bool satppa_clock_boundaries(void)
{
	satp_master_key master = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t mid[SATP_MID_SIZE] = { 0U };
	bool res;

	m_clock_override = true;
	m_clock_value = 0U;
	packet.utctime = 1000U;
	res = satp_packet_time_valid(&packet) == false &&
		satp_credential_expiration_valid(UINT64_MAX) == false &&
		satp_generate_master_key(&master, mid) == false && master.expiration == 0U;
	m_clock_value = UINT64_MAX;
	res = res && satp_packet_time_valid(&packet) == false &&
		satp_generate_master_key(&master, mid) == false && master.expiration == 0U;
	m_clock_value = 1000U;
	packet.utctime = 1000U - SATP_PACKET_TIME_THRESHOLD;
	res = res && satp_packet_time_valid(&packet) == true;
	--packet.utctime;
	res = res && satp_packet_time_valid(&packet) == false;
	packet.utctime = 1000U + SATP_PACKET_TIME_THRESHOLD;
	res = res && satp_packet_time_valid(&packet) == true;
	++packet.utctime;
	res = res && satp_packet_time_valid(&packet) == false;
	packet.utctime = UINT64_MAX;
	res = res && satp_packet_time_valid(&packet) == false;
	m_clock_override = false;
	return res;
}

/*! \brief Exercise automatic logger creation/reuse using an isolated HOME in this process.
 * \return True if directory creation, reference release and failed default lookup behave correctly.
 * \note This is the final test to use HOME; all filesystem data is disposable and removed.
 */
static bool satppa_logger_default(void)
{
	char root[] = "/tmp/satp-pa-home-XXXXXX";
	char docs[QSC_SYSTEM_MAX_PATH] = { 0U };
	char path[QSC_SYSTEM_MAX_PATH] = { 0U };
	char* previous;
	char* saved;
	bool res;

	previous = getenv("HOME");
	saved = previous != NULL ? strdup(previous) : NULL;

	if ((previous != NULL && saved == NULL) || mkdtemp(root) == NULL)
	{
		free(saved);
		return false;
	}

	res = setenv("HOME", root, 1) == 0;
	(void)snprintf(docs, sizeof(docs), "%s/Documents", root);
	(void)snprintf(path, sizeof(path), "%s/Documents/%s/%s", root, SATP_LOGGER_PATH, SATP_LOGGER_FILE);
	satp_logger_dispose();
	satp_logger_acquire();
	res = res && satp_logger_exists() == false;
	satp_logger_release();
	res = mkdir(docs, 0700) == 0 && res;
	satp_logger_acquire();
	res = res && satp_logger_exists() == true && satp_logger_write("isolated default");
	satp_logger_acquire();
	satp_logger_release();
	res = res && satp_logger_exists() == true;
	satp_logger_release();
	res = res && satp_logger_exists() == false;
	satp_logger_acquire();
	res = res && satp_logger_exists() == true;
	satp_logger_release();
	satp_logger_initialize(NULL);
	res = res && satp_logger_exists() == true;
	satp_logger_dispose();
	res = unlink(path) == 0 && res;
	(void)snprintf(path, sizeof(path), "%s/Documents/%s", root, SATP_LOGGER_PATH);
	res = rmdir(path) == 0 && res;
	res = rmdir(docs) == 0 && res;
	res = rmdir(root) == 0 && res;

	if (saved != NULL)
	{
		res = setenv("HOME", saved, 1) == 0 && res;
		free(saved);
	}
	else
	{
		res = unsetenv("HOME") == 0 && res;
	}

	satp_logger_initialize("");
	return res;
}

/*! \brief Run an actual native server exchange over a private socket pair and emit a selected fixture.
 * \param argument Unused, fixture state published before thread creation.
 * \return NULL after socket closure, cipher disposal and fixture result publication through join.
 */
static void* satppa_peer_worker(void* argument)
{
	satp_connection_state state = { 0U };
	satp_kex_server_state kex = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t did[SATP_DID_SIZE] = { 0U };
	uint8_t request[SATP_HEADER_SIZE + SATP_DID_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE] = { 0U };
	uint8_t plain[SATP_DID_SIZE + SATP_HASH_SIZE] = { 0U };
	uint8_t response[SATP_HEADER_SIZE + SATP_SID_SIZE + SATP_MACTAG_SIZE] = { 0U };
	uint8_t sid[SATP_SID_SIZE] = { 0U };
	size_t length;
	bool res;

	(void)argument;
	state.target.connection = m_peer;
	state.target.connection_status = qsc_socket_state_connected;
	qsc_memutils_copy(kex.sdk, m_peer_key.sdk, sizeof(kex.sdk));
	qsc_memutils_copy(kex.stc, m_peer_key.stc, sizeof(kex.stc));
	qsc_memutils_copy(kex.sid, m_peer_key.sid, sizeof(kex.sid));
	kex.expiration = m_peer_key.expiration;
	res = satp_kex_server_key_exchange_bound(&kex, &state, did) == satp_error_none;

	if (res == true)
	{
		struct timeval timeout = { 3, 0 };

		(void)setsockopt(m_peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
		res = qsc_socket_receive_all(&state.target, request, sizeof(request), qsc_socket_receive_flag_none) == sizeof(request);

		if (res == true)
		{
			packet.pmessage = request + SATP_HEADER_SIZE;
			satp_packet_header_deserialize(request, &packet);
			res = packet.msglen == sizeof(request) - SATP_HEADER_SIZE &&
				satp_decrypt_packet(&state, &packet, plain, &length) == satp_error_none &&
				length == sizeof(plain) && qsc_memutils_are_equal(did, plain, SATP_DID_SIZE);
		}
	}

	if (res == true && m_peer_mode != satppa_peer_auth_eof)
	{
		qsc_memutils_copy(sid, m_peer_key.sid, sizeof(sid));
		if (m_peer_mode == satppa_peer_auth_identity)
		{
			sid[0U] ^= 1U;
		}

		packet.pmessage = response + SATP_HEADER_SIZE;
		res = satp_encrypt_packet(&state, sid, sizeof(sid), &packet) == satp_error_none;

		if (res == true)
		{
			if (m_peer_mode == satppa_peer_auth_length)
			{
				--packet.msglen;
			}
			satp_packet_header_serialize(&packet, response);
			if (m_peer_mode == satppa_peer_auth_tag)
			{
				response[sizeof(response) - 1U] ^= 1U;
			}
			res = qsc_socket_send_all(&state.target, response, sizeof(response), qsc_socket_send_flag_none) == sizeof(response);
		}
	}

	if (res == true && m_peer_mode >= satppa_peer_short_body &&
		m_peer_mode != satppa_peer_thread_fail && m_peer_mode != satppa_peer_rx_header)
	{
		uint8_t record[SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U] = { 0U };
		uint8_t msg = 0xA5U;

		if (m_peer_mode == satppa_peer_close)
		{
			satp_connection_close(&state, satp_error_authentication_failure, true);
		}
		else if (m_peer_mode == satppa_peer_invalid_size)
		{
			satp_packet_header_create(&packet, satp_flag_encrypted_message, state.txseq + 1U, SATP_MACTAG_SIZE);
			satp_packet_header_serialize(&packet, record);
			res = qsc_socket_send_all(&state.target, record, SATP_HEADER_SIZE, qsc_socket_send_flag_none) == SATP_HEADER_SIZE;
		}
		else
		{
			packet.pmessage = record + SATP_HEADER_SIZE;
			res = satp_encrypt_packet(&state, &msg, sizeof(msg), &packet) == satp_error_none;
			if (res == true)
			{
				if (m_peer_mode == satppa_peer_invalid_flag)
				{
					packet.flag = satp_flag_connect_request;
				}
				satp_packet_header_serialize(&packet, record);
				if (m_peer_mode == satppa_peer_invalid_tag)
				{
					record[sizeof(record) - 1U] ^= 1U;
				}
				length = m_peer_mode == satppa_peer_short_body ? sizeof(record) - 1U : sizeof(record);
				res = qsc_socket_send_all(&state.target, record, length, qsc_socket_send_flag_none) == length;
			}
		}
	}

	if (state.target.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_shut_down(&state.target, qsc_socket_shut_down_flag_send);
		(void)qsc_socket_close_socket(&state.target);
	}

	satp_connection_dispose(&state);
	qsc_memutils_secure_erase(plain, sizeof(plain));
	m_peer_result = res;
	return NULL;
}

/*! \brief Wait for native receiver completion before returning from the sender.
 * \param cns Borrowed connection; never closed or retained by this test callback.
 */
static void satppa_wait_receiver(satp_connection_state* cns)
{
	(void)cns;

	for (size_t i = 0U; i < 3000U && atomic_load(&m_receive_done) == false; ++i)
	{
		qsc_async_thread_sleep(1U);
	}

	m_sender_result = atomic_load(&m_receive_done);
}

/*! \brief Run actual IPv4 or IPv6 client against a disposable local socket-pair endpoint.
 * \param ipv6 Select client entry point.
 * \param mode Selected fixture behavior.
 * \return True when native client status, receiver termination, and no data delivery agree.
 */
static bool satppa_client_peer_case(bool ipv6, satppa_peer_mode mode)
{
	satp_device_key device = { 0U };
	qsc_ipinfo_ipv4_address ip4 = qsc_ipinfo_ipv4_address_loopback();
	qsc_ipinfo_ipv6_address ip6 = qsc_ipinfo_ipv6_address_loopback();
	uint8_t did[SATP_DID_SIZE] = { 0U };
	uint8_t pass[SATP_HASH_SIZE] = { 0xA5U };
	satp_errors result;
	bool res;

	qsc_memutils_clear(&m_peer_key, sizeof(m_peer_key));
	m_peer_key.expiration = UINT64_MAX;
	m_peer_key.sdk[0U] = 0xA5U;
	m_peer_key.stc[0U] = 0x5AU;
	res = satp_generate_device_key_checked(&device, &m_peer_key, did);

	if (res == false)
	{
		return false;
	}

	device.spass = pass;
	m_fault = satppa_fault_peer;
	m_peer_mode = mode;
	m_peer_started = false;
	m_peer_result = false;
	m_sender_result = false;
	atomic_store(&m_receive_done, false);

	if (ipv6 == true)
	{
		result = satp_client_connect_ipv6(&device, &ip6, SATP_SERVER_PORT, &satppa_wait_receiver, &satppa_no_receive);
	}
	else
	{
		result = satp_client_connect_ipv4(&device, &ip4, SATP_SERVER_PORT, &satppa_wait_receiver, &satppa_no_receive);
	}

	if (m_peer_started == true)
	{
		res = pthread_join(m_peer_thread, NULL) == 0 && m_peer_result;
	}
	else
	{
		res = false;
	}

	m_peer = -1;
	m_fault = satppa_fault_none;
	qsc_memutils_secure_erase(&device, sizeof(device));
	qsc_memutils_secure_erase(&m_peer_key, sizeof(m_peer_key));

	if (mode == satppa_peer_thread_fail)
	{
		res = res && result == satp_error_allocation_failure && m_sender_result == false;
	}
	else if (mode < satppa_peer_short_body)
	{
		res = res && result == satp_error_authentication_failure && m_sender_result == false;
	}
	else
	{
		res = res && result == satp_error_none && m_sender_result == true;
	}

	if (res == false)
	{
		printf("  peer mode %u, IPv6 %u, client status %u, peer %u, receiver %u\n",
			(unsigned int)mode, (unsigned int)ipv6, (unsigned int)result, (unsigned int)m_peer_result, (unsigned int)m_sender_result);
	}

	return res;
}

/*! \brief Run one peer case through both client address-family entry points.
 * \param mode Selected disposable peer scenario.
 * \return True if both exact outcomes agree.
 */
static bool satppa_client_peer_pair(satppa_peer_mode mode)
{
	bool ip4;
	bool ip6;

	ip4 = satppa_client_peer_case(false, mode);
	ip6 = satppa_client_peer_case(true, mode);
	return ip4 && ip6;
}

/*! \brief Run the disposable client peer. \param argument Unused. \return NULL after cleanup. */
static void* satppa_server_peer_worker(void* argument);

/*! \brief Real native readiness check. \param sock Borrowed socket. \param timeout Wait interval. \return Readiness. */
bool __real_qsc_socket_receive_ready(const qsc_socket* sock, const struct timeval* timeout);

/*! \brief The isolated listener accepts exactly one private socket pair and waits for worker/peer completion.
 * \param sock Borrowed listening socket. \param timeout Real readiness wait interval when not injecting.
 * \return True only when the controlled fixture is ready to accept, otherwise real readiness.
 */
bool __wrap_qsc_socket_receive_ready(const qsc_socket* sock, const struct timeval* timeout)
{
	if (m_fault == satppa_fault_server_peer)
	{
		if (m_server_accepted == false)
		{
			return true;
		}

		if (m_server_peer_mode == satppa_server_peer_accept_fail)
		{
			satp_server_quit();
			return false;
		}

		if ((atomic_load(&m_receive_done) == true && atomic_load(&m_peer_done) == true) || ++m_server_polls >= 5000U)
		{
			satp_server_quit();
		}
		else
		{
			qsc_async_thread_sleep(1U);
		}

		return false;
	}

	return __real_qsc_socket_receive_ready(sock, timeout);
}

/*! \brief Real native accept. \param source Borrowed listener. \param target Writable accepted socket. \return Native status. */
qsc_socket_exceptions __real_qsc_socket_accept(const qsc_socket* source, qsc_socket* target);

/*! \brief Supply a real private transport pair instead of any externally exposed listener connection.
 * \param source Borrowed listening socket. \param target Writable accepted socket.
 * \return Native status or isolated fixture error.
 */
qsc_socket_exceptions __wrap_qsc_socket_accept(const qsc_socket* source, qsc_socket* target)
{
	int fd[2U];

	if (m_fault == satppa_fault_server_peer)
	{
		m_server_accepted = true;

		if (m_server_peer_mode == satppa_server_peer_accept_fail)
		{
			return qsc_socket_exception_error;
		}

		if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0)
		{
			target->connection = fd[0U];
			target->connection_status = qsc_socket_state_connected;
			m_peer = fd[1U];
			m_peer_started = pthread_create(&m_peer_thread, NULL, &satppa_server_peer_worker, NULL) == 0;

			if (m_peer_started == true)
			{
				return qsc_socket_exception_success;
			}

			(void)close(fd[0U]);
			(void)close(fd[1U]);
			m_peer = -1;
		}

		satp_server_quit();
		return qsc_socket_exception_error;
	}

	return __real_qsc_socket_accept(source, target);
}

/*! \brief Accept exactly the fixture's protected application request, or deliberately refuse it.
 * \param cns Borrowed established channel. \param msg Borrowed authenticated request. \param length Request bytes.
 * \return Admission only for the expected identity, fixed-width passphrase and selected mode.
 */
static bool satppa_server_peer_auth(satp_connection_state* cns, const uint8_t* msg, size_t length)
{
	uint8_t expected[SATP_DID_SIZE + SATP_HASH_SIZE] = { 0U };

	(void)cns;
	expected[SATP_DID_SIZE] = 0xA5U;
	++m_auth_count;
	return length == sizeof(expected) && qsc_memutils_are_equal(expected, msg, sizeof(expected)) &&
		m_server_peer_mode != satppa_server_peer_auth_reject;
}

/*! \brief Count native disconnect notification exactly once after an admitted exchange.
 * \param cns Borrowed receiver-owned connection, never retained or closed by this callback.
 */
static void satppa_server_peer_disconnect(satp_connection_state* cns)
{
	(void)cns;
	++m_disconnect_count;
}

/*! \brief Execute actual native client KEX and application records against the real server worker.
 * \param argument Unused. \return NULL after closing socket and publishing result.
 */
static void* satppa_server_peer_worker(void* argument)
{
	satp_connection_state state = { 0U };
	satp_kex_client_state kex = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t auth[SATP_DID_SIZE + SATP_HASH_SIZE] = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_DID_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE] = { 0U };
	uint8_t answer[SATP_HEADER_SIZE + SATP_SID_SIZE + SATP_MACTAG_SIZE] = { 0U };
	uint8_t sid[SATP_SID_SIZE] = { 0U };
	size_t length;
	bool res;

	(void)argument;
	state.target.connection = m_peer;
	state.target.connection_status = qsc_socket_state_connected;
	res = true;

	if (m_server_peer_mode == satppa_server_peer_thread_fail)
	{
		struct timeval timeout = { 3, 0 };
		uint8_t byte;

		(void)setsockopt(m_peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
		res = recv(m_peer, &byte, 1U, 0) == 0;
	}
	else if (m_server_peer_mode != satppa_server_peer_kex_eof)
	{
		kex.expiration = m_peer_key.expiration;
		qsc_memutils_copy(kex.kid, m_peer_key.sid, sizeof(m_peer_key.sid));
		qsc_memutils_copy(kex.stc, m_peer_key.stc, sizeof(kex.stc));
		res = satp_extract_device_key(kex.dk, m_peer_key.sdk, kex.kid) == true &&
			satp_kex_client_key_exchange(&kex, &state) == satp_error_none;

		if (res == true)
		{
			struct timeval timeout = { 3, 0 };

			(void)setsockopt(m_peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
			auth[SATP_DID_SIZE] = 0xA5U;
			if (m_server_peer_mode == satppa_server_peer_auth_identity)
			{
				auth[0U] = 1U;
			}
			length = m_server_peer_mode == satppa_server_peer_auth_short ? sizeof(auth) - 1U : sizeof(auth);
			packet.pmessage = wire + SATP_HEADER_SIZE;
			res = satp_encrypt_packet(&state, auth, length, &packet) == satp_error_none;
			if (res == true)
			{
				satp_packet_header_serialize(&packet, wire);
				length = SATP_HEADER_SIZE + packet.msglen;
				res = qsc_socket_send_all(&state.target, wire, length, qsc_socket_send_flag_none) == length;
			}

			if (res == true && m_server_peer_mode >= satppa_server_peer_short_body)
			{
				res = qsc_socket_receive_all(&state.target, answer, sizeof(answer), qsc_socket_receive_flag_none) == sizeof(answer);
				if (res == true)
				{
					packet.pmessage = answer + SATP_HEADER_SIZE;
					satp_packet_header_deserialize(answer, &packet);
					res = packet.msglen == sizeof(answer) - SATP_HEADER_SIZE &&
						satp_decrypt_packet(&state, &packet, sid, &length) == satp_error_none &&
						length == sizeof(sid) && qsc_memutils_are_equal(sid, m_peer_key.sid, sizeof(sid));
				}

				if (res == true && m_server_peer_mode == satppa_server_peer_close)
				{
					satp_connection_close(&state, satp_error_authentication_failure, true);
				}
				else if (res == true)
				{
					uint8_t record[SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U] = { 0U };
					uint8_t message = 0xA5U;

					if (m_server_peer_mode == satppa_server_peer_invalid_size)
					{
						satp_packet_header_create(&packet, satp_flag_encrypted_message, state.txseq + 1U, SATP_MACTAG_SIZE);
						satp_packet_header_serialize(&packet, record);
						length = SATP_HEADER_SIZE;
					}
					else
					{
						packet.pmessage = record + SATP_HEADER_SIZE;
						res = satp_encrypt_packet(&state, &message, sizeof(message), &packet) == satp_error_none;
						if (m_server_peer_mode == satppa_server_peer_invalid_flag)
						{
							packet.flag = satp_flag_connect_request;
						}
						satp_packet_header_serialize(&packet, record);
						if (m_server_peer_mode == satppa_server_peer_invalid_tag)
						{
							record[sizeof(record) - 1U] ^= 1U;
						}
						length = m_server_peer_mode == satppa_server_peer_short_body ? sizeof(record) - 1U : sizeof(record);
					}

					res = res && qsc_socket_send_all(&state.target, record, length, qsc_socket_send_flag_none) == length;
				}
			}
		}
	}

	if (state.target.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_shut_down(&state.target, qsc_socket_shut_down_flag_send);
		(void)qsc_socket_close_socket(&state.target);
	}
	satp_connection_dispose(&state);
	qsc_memutils_secure_erase(auth, sizeof(auth));
	m_peer_result = res;
	atomic_store(&m_peer_done, true);
	return NULL;
}

/*! \brief Execute a real native listener and worker with a single private test transport.
 * \param mode Selected peer behavior.
 * \return True when the listener drains and callback counts match the selected authentication stage.
 */
static bool satppa_server_peer_case(satppa_server_peer_mode mode)
{
	satp_errors status;
	size_t expected_auth;
	size_t expected_disconnect;
	bool res;

	qsc_memutils_clear(&m_peer_key, sizeof(m_peer_key));
	m_peer_key.expiration = UINT64_MAX;
	m_peer_key.sdk[0U] = 0xA5U;
	m_peer_key.stc[0U] = 0x5AU;
	m_fault = satppa_fault_server_peer;
	m_server_peer_mode = mode;
	m_server_accepted = false;
	m_peer_started = false;
	m_peer_result = false;
	m_server_polls = 0U;
	m_auth_count = 0U;
	m_disconnect_count = 0U;
	atomic_store(&m_receive_done, false);
	atomic_store(&m_peer_done, false);

	status = satp_server_start_ipv4(&m_peer_key, &satppa_no_receive, &satppa_server_peer_disconnect, &satppa_server_peer_auth);
	res = m_peer_started == true;
	if (m_peer_started == true)
	{
		res = pthread_join(m_peer_thread, NULL) == 0 && m_peer_result;
	}

	expected_auth = mode >= satppa_server_peer_auth_reject && mode < satppa_server_peer_accept_fail ? 1U : 0U;
	expected_disconnect = mode == satppa_server_peer_kex_eof || mode >= satppa_server_peer_accept_fail ? 0U : 1U;
	if (mode == satppa_server_peer_accept_fail)
	{
		res = m_peer_started == false && status == satp_error_accept_fail;
	}
	else
	{
		res = res && (mode == satppa_server_peer_thread_fail ? status == satp_error_allocation_failure : status == satp_error_none) &&
			atomic_load(&m_receive_done) == true;
	}
	res = res &&
		m_server_polls < 5000U && m_auth_count == expected_auth && m_disconnect_count == expected_disconnect &&
		satp_connections_size() == 0U;
	m_peer = -1;
	m_fault = satppa_fault_none;
	qsc_memutils_secure_erase(&m_peer_key, sizeof(m_peer_key));

	if (res == false)
	{
		printf("  server mode %u, status %u, peer %u, auth %zu, disconnect %zu, polls %zu\n",
			(unsigned int)mode, (unsigned int)status, (unsigned int)m_peer_result, m_auth_count, m_disconnect_count, m_server_polls);
	}

	return res;
}

/*! \brief Exercise client auth eof using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_auth_eof_test(void)
{
	return satppa_client_peer_pair(satppa_peer_auth_eof);
}

/*! \brief Exercise client auth identity using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_auth_identity_test(void)
{
	return satppa_client_peer_pair(satppa_peer_auth_identity);
}

/*! \brief Exercise client auth length using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_auth_length_test(void)
{
	return satppa_client_peer_pair(satppa_peer_auth_length);
}

/*! \brief Exercise client auth tag using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_auth_tag_test(void)
{
	return satppa_client_peer_pair(satppa_peer_auth_tag);
}

/*! \brief Exercise client short body using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_short_body_test(void)
{
	return satppa_client_peer_pair(satppa_peer_short_body);
}

/*! \brief Exercise client invalid size using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_invalid_size_test(void)
{
	return satppa_client_peer_pair(satppa_peer_invalid_size);
}

/*! \brief Exercise client invalid flag using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_invalid_flag_test(void)
{
	return satppa_client_peer_pair(satppa_peer_invalid_flag);
}

/*! \brief Exercise client invalid tag using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_invalid_tag_test(void)
{
	return satppa_client_peer_pair(satppa_peer_invalid_tag);
}

/*! \brief Exercise client close using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_client_close_test(void)
{
	return satppa_client_peer_pair(satppa_peer_close);
}

/*! \brief Exercise server kex eof using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_kex_eof_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_kex_eof);
}

/*! \brief Exercise server auth short using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_auth_short_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_auth_short);
}

/*! \brief Exercise server auth identity using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_auth_identity_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_auth_identity);
}

/*! \brief Exercise server auth reject using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_auth_reject_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_auth_reject);
}

/*! \brief Exercise server short body using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_short_body_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_short_body);
}

/*! \brief Exercise server invalid size using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_invalid_size_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_invalid_size);
}

/*! \brief Exercise server invalid flag using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_invalid_flag_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_invalid_flag);
}

/*! \brief Exercise server invalid tag using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_invalid_tag_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_invalid_tag);
}

/*! \brief Exercise server close using the isolated peer fixture.
 * \return True when native terminal state and callbacks match the fixture.
 */
static bool satppa_server_close_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_close);
}

/*! \brief Client receiver header allocation failure. \return True when the native outcome and callbacks match. */
static bool satppa_client_rx_header_test(void)
{
	return satppa_client_peer_pair(satppa_peer_rx_header);
}

/*! \brief Client receiver record resize failure. \return True when the native outcome and callbacks match. */
static bool satppa_client_rx_resize_test(void)
{
	return satppa_client_peer_pair(satppa_peer_rx_resize);
}

/*! \brief Client receiver plaintext allocation failure. \return True when the native outcome and callbacks match. */
static bool satppa_client_rx_plain_test(void)
{
	return satppa_client_peer_pair(satppa_peer_rx_plain);
}

/*! \brief Client receiver thread creation failure. \return True when the native outcome and callbacks match. */
static bool satppa_client_thread_fail_test(void)
{
	return satppa_client_peer_pair(satppa_peer_thread_fail);
}

/*! \brief Server receive record resize failure. \return True when the native outcome and callbacks match. */
static bool satppa_server_rx_resize_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_rx_resize);
}

/*! \brief Server receive plaintext allocation failure. \return True when the native outcome and callbacks match. */
static bool satppa_server_rx_plain_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_rx_plain);
}

/*! \brief Server listener accept failure. \return True when the native outcome and callbacks match. */
static bool satppa_server_accept_fail_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_accept_fail);
}

/*! \brief Server receiver thread creation failure. \return True when the native outcome and callbacks match. */
static bool satppa_server_thread_fail_test(void)
{
	return satppa_server_peer_case(satppa_server_peer_thread_fail);
}

/*! \brief Verify legacy connected-error output and a silent native close over isolated transports.
 * \return True when the complete error body agrees and silent close transmits no bytes.
 */
static bool satppa_connected_close_test(void)
{
	satp_connection_state state = { 0U };
	qsc_socket peer = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_ERROR_SIZE] = { 0U };
	int fd[2U];
	bool res;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		return false;
	}
	state.target.connection = fd[0U];
	state.target.connection_status = qsc_socket_state_connected;
	peer.connection = fd[1U];
	peer.connection_status = qsc_socket_state_connected;
	satp_client_send_error(&state.target, satp_error_invalid_input);
	res = qsc_socket_receive_all(&peer, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire) &&
		wire[SATP_HEADER_SIZE] == satp_error_invalid_input;
	satp_connection_close(&state, satp_error_none, false);
	res = res && recv(peer.connection, wire, sizeof(wire), MSG_DONTWAIT) == 0;
	(void)qsc_socket_close_socket(&peer);
	satp_connection_dispose(&state);
	return res;
}

/*! \brief Reject a complete KEX response with an invalid header and authenticate no session.
 * \return True on deterministic invalid-header status and cleared client exchange state.
 */
static bool satppa_kex_header_test(void)
{
	satp_connection_state state = { 0U };
	satp_kex_client_state client = { 0U };
	qsc_socket peer = { 0U };
	satp_network_packet packet = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_HASH_SIZE + SATP_MACTAG_SIZE] = { 0U };
	int fd[2U];
	bool res;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		return false;
	}
	state.target.connection = fd[0U];
	state.target.connection_status = qsc_socket_state_connected;
	peer.connection = fd[1U];
	peer.connection_status = qsc_socket_state_connected;
	client.dk[0U] = 1U;
	client.expiration = UINT64_MAX;
	packet.pmessage = wire + SATP_HEADER_SIZE;
	satp_packet_header_create(&packet, satp_flag_connect_request, 0U, sizeof(wire) - SATP_HEADER_SIZE);
	satp_packet_header_serialize(&packet, wire);
	res = qsc_socket_send_all(&peer, wire, sizeof(wire), qsc_socket_send_flag_none) == sizeof(wire);

	if (res == true)
	{
		res = satp_kex_client_key_exchange(&client, &state) == satp_error_invalid_request &&
			state.exflag != satp_flag_session_established && qsc_memutils_zeroed(&client, sizeof(client)) == true;
	}
	(void)qsc_socket_close_socket(&state.target);
	(void)qsc_socket_close_socket(&peer);
	satp_connection_dispose(&state);
	return res;
}

/*! \brief Execute named startup fault tests sequentially.
 * \return Zero only when every case passes.
 */
int main(void)
{
	unsigned int passed = 0U;

	printf("SATP PA native lifecycle fault assurance | %s | isolated fixtures\n", SATP_CONFIG_STRING);
	satp_logger_initialize("");

	if (satppa_client_first() == true)
	{
		printf("[PASS] SATP-PA-LF01 client first allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF01 client first allocation failure invariant failed\n");
	}

	if (satppa_client_second() == true)
	{
		printf("[PASS] SATP-PA-LF02 client second allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF02 client second allocation failure invariant failed\n");
	}

	if (satppa_client_aligned() == true)
	{
		printf("[PASS] SATP-PA-LF03 client aligned allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF03 client aligned allocation failure invariant failed\n");
	}

	if (satppa_client_transport() == true)
	{
		printf("[PASS] SATP-PA-LF04 client transport failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF04 client transport failure invariant failed\n");
	}

	if (satppa_client_erased() == true)
	{
		printf("[PASS] SATP-PA-LF05 client erased leaf rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF05 client erased leaf rejection invariant failed\n");
	}

	if (satppa_client_exhausted() == true)
	{
		printf("[PASS] SATP-PA-LF06 client exhausted leaf rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF06 client exhausted leaf rejection invariant failed\n");
	}

	if (satppa_server_create() == true)
	{
		printf("[PASS] SATP-PA-LF07 listener socket creation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF07 listener socket creation failure invariant failed\n");
	}

	if (satppa_server_bind() == true)
	{
		printf("[PASS] SATP-PA-LF08 listener bind failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF08 listener bind failure invariant failed\n");
	}

	if (satppa_server_listen() == true)
	{
		printf("[PASS] SATP-PA-LF09 listener listen failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF09 listener listen failure invariant failed\n");
	}

	if (satppa_server_pool() == true)
	{
		printf("[PASS] SATP-PA-LF10 listener pool allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF10 listener pool allocation failure invariant failed\n");
	}

	if (satppa_server_workers() == true)
	{
		printf("[PASS] SATP-PA-LF11 listener worker-array allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF11 listener worker-array allocation failure invariant failed\n");
	}

	if (satppa_kex_expired() == true)
	{
		printf("[PASS] SATP-PA-LF12 expired server exchange key\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF12 expired server exchange key invariant failed\n");
	}

	if (satppa_kex_scope() == true)
	{
		printf("[PASS] SATP-PA-LF13 server exchange scope mismatch\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF13 server exchange scope mismatch invariant failed\n");
	}

	if (satppa_kex_exhausted() == true)
	{
		printf("[PASS] SATP-PA-LF14 server exchange exhausted leaf\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF14 server exchange exhausted leaf invariant failed\n");
	}

	if (satppa_record_guards() == true)
	{
		printf("[PASS] SATP-PA-LF15 record invalid input and sequence guards\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF15 record invalid input and sequence guards invariant failed\n");
	}

	if (satppa_checked_guards() == true)
	{
		printf("[PASS] SATP-PA-LF16 checked frame invalid input guards\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF16 checked frame invalid input guards invariant failed\n");
	}

	if (satppa_legacy_guards() == true)
	{
		printf("[PASS] SATP-PA-LF17 Legacy credential serialization guards\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF17 Legacy credential serialization guards invariant failed\n");
	}

	if (satppa_issuance_guards() == true)
	{
		printf("[PASS] SATP-PA-LF18 Credential issuance rejection and erasure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF18 Credential issuance rejection and erasure invariant failed\n");
	}

	if (satppa_legacy_frames() == true)
	{
		printf("[PASS] SATP-PA-LF19 Legacy frame boundary guards\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF19 Legacy frame boundary guards invariant failed\n");
	}

	if (satppa_entry_guards() == true)
	{
		printf("[PASS] SATP-PA-LF20 Client and listener input validation\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF20 Client and listener input validation invariant failed\n");
	}

	if (satppa_error_guards() == true)
	{
		printf("[PASS] SATP-PA-LF21 Protected error metadata rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF21 Protected error metadata rejection invariant failed\n");
	}

	if (satppa_cipher_guards() == true)
	{
		printf("[PASS] SATP-PA-LF22 Cipher record boundary guards\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF22 Cipher record boundary guards invariant failed\n");
	}

	if (satppa_passphrase_guards() == true)
	{
		printf("[PASS] SATP-PA-LF23 Passphrase and verifier validation\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF23 Passphrase and verifier validation invariant failed\n");
	}

	if (satppa_pool_shutdown() == true)
	{
		printf("[PASS] SATP-PA-LF24 Pool shutdown and worker ownership\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF24 Pool shutdown and worker ownership invariant failed\n");
	}

	if (satppa_logger_boundaries() == true)
	{
		printf("[PASS] SATP-PA-LF25 Diagnostic path and record boundaries\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF25 Diagnostic path and record boundaries invariant failed\n");
	}

	if (satppa_disconnected_guards() == true)
	{
		printf("[PASS] SATP-PA-LF26 Disconnected socket and exchange guards\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF26 Disconnected socket and exchange guards invariant failed\n");
	}

	if (satppa_clock_boundaries() == true)
	{
		printf("[PASS] SATP-PA-LF27 Clock failure and freshness boundaries\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF27 Clock failure and freshness boundaries invariant failed\n");
	}

	if (satppa_logger_default() == true)
	{
		printf("[PASS] SATP-PA-LF28 Isolated default diagnostic path lifecycle\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF28 Isolated default diagnostic path lifecycle invariant failed\n");
	}

	if (satppa_client_auth_eof_test() == true)
	{
		printf("[PASS] SATP-PA-LF29 Authentication transport closure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF29 Authentication transport closure invariant failed\n");
	}

	if (satppa_client_auth_identity_test() == true)
	{
		printf("[PASS] SATP-PA-LF30 Authenticated wrong server identity\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF30 Authenticated wrong server identity invariant failed\n");
	}

	if (satppa_client_auth_length_test() == true)
	{
		printf("[PASS] SATP-PA-LF31 Authentication response length mismatch\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF31 Authentication response length mismatch invariant failed\n");
	}

	if (satppa_client_auth_tag_test() == true)
	{
		printf("[PASS] SATP-PA-LF32 Authentication response tag rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF32 Authentication response tag rejection invariant failed\n");
	}

	if (satppa_client_short_body_test() == true)
	{
		printf("[PASS] SATP-PA-LF33 Receive-loop incomplete record body\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF33 Receive-loop incomplete record body invariant failed\n");
	}

	if (satppa_client_invalid_size_test() == true)
	{
		printf("[PASS] SATP-PA-LF34 Receive-loop invalid record size\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF34 Receive-loop invalid record size invariant failed\n");
	}

	if (satppa_client_invalid_flag_test() == true)
	{
		printf("[PASS] SATP-PA-LF35 Receive-loop invalid record flag\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF35 Receive-loop invalid record flag invariant failed\n");
	}

	if (satppa_client_invalid_tag_test() == true)
	{
		printf("[PASS] SATP-PA-LF36 Receive-loop invalid record tag\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF36 Receive-loop invalid record tag invariant failed\n");
	}

	if (satppa_client_close_test() == true)
	{
		printf("[PASS] SATP-PA-LF37 Receive-loop authenticated close\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF37 Receive-loop authenticated close invariant failed\n");
	}

	if (satppa_server_kex_eof_test() == true)
	{
		printf("[PASS] SATP-PA-LF38 Server incomplete key exchange\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF38 Server incomplete key exchange invariant failed\n");
	}

	if (satppa_server_auth_short_test() == true)
	{
		printf("[PASS] SATP-PA-LF39 Server rejects incorrect authentication length\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF39 Server rejects incorrect authentication length invariant failed\n");
	}

	if (satppa_server_auth_identity_test() == true)
	{
		printf("[PASS] SATP-PA-LF40 Server rejects wrong authentication identity\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF40 Server rejects wrong authentication identity invariant failed\n");
	}

	if (satppa_server_auth_reject_test() == true)
	{
		printf("[PASS] SATP-PA-LF41 Server application authentication refusal\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF41 Server application authentication refusal invariant failed\n");
	}

	if (satppa_server_short_body_test() == true)
	{
		printf("[PASS] SATP-PA-LF42 Server incomplete record body\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF42 Server incomplete record body invariant failed\n");
	}

	if (satppa_server_invalid_size_test() == true)
	{
		printf("[PASS] SATP-PA-LF43 Server invalid record size\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF43 Server invalid record size invariant failed\n");
	}

	if (satppa_server_invalid_flag_test() == true)
	{
		printf("[PASS] SATP-PA-LF44 Server invalid record flag\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF44 Server invalid record flag invariant failed\n");
	}

	if (satppa_server_invalid_tag_test() == true)
	{
		printf("[PASS] SATP-PA-LF45 Server invalid record tag\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF45 Server invalid record tag invariant failed\n");
	}

	if (satppa_server_close_test() == true)
	{
		printf("[PASS] SATP-PA-LF46 Server authenticated close\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF46 Server authenticated close invariant failed\n");
	}

	if (satppa_client_rx_header_test() == true)
	{
		printf("[PASS] SATP-PA-LF47 Client receiver header allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF47 Client receiver header allocation failure invariant failed\n");
	}

	if (satppa_client_rx_resize_test() == true)
	{
		printf("[PASS] SATP-PA-LF48 Client receiver record resize failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF48 Client receiver record resize failure invariant failed\n");
	}

	if (satppa_client_rx_plain_test() == true)
	{
		printf("[PASS] SATP-PA-LF49 Client receiver plaintext allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF49 Client receiver plaintext allocation failure invariant failed\n");
	}

	if (satppa_client_thread_fail_test() == true)
	{
		printf("[PASS] SATP-PA-LF50 Client receiver thread creation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF50 Client receiver thread creation failure invariant failed\n");
	}

	if (satppa_server_rx_resize_test() == true)
	{
		printf("[PASS] SATP-PA-LF51 Server receive record resize failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF51 Server receive record resize failure invariant failed\n");
	}

	if (satppa_server_rx_plain_test() == true)
	{
		printf("[PASS] SATP-PA-LF52 Server receive plaintext allocation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF52 Server receive plaintext allocation failure invariant failed\n");
	}

	if (satppa_server_accept_fail_test() == true)
	{
		printf("[PASS] SATP-PA-LF53 Server listener accept failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF53 Server listener accept failure invariant failed\n");
	}

	if (satppa_server_thread_fail_test() == true)
	{
		printf("[PASS] SATP-PA-LF54 Server receiver thread creation failure\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF54 Server receiver thread creation failure invariant failed\n");
	}

	if (satppa_connected_close_test() == true)
	{
		printf("[PASS] SATP-PA-LF55 Legacy connected socket error and silent close\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF55 Legacy connected socket error and silent close invariant failed\n");
	}

	if (satppa_kex_header_test() == true)
	{
		printf("[PASS] SATP-PA-LF56 Client invalid key-exchange response header\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-LF56 Client invalid key-exchange response header invariant failed\n");
	}

	satp_logger_dispose();
	printf("Summary: %u passed, %u failed\n", passed, 56U - passed);
	return passed == 56U ? 0 : 1;
}
