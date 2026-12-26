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
 * \brief Native client/listener startup fault assurance.
 * \details GNU linker injection in this isolated Linux campaign executable only.
 * Native protocol code and dependency binaries are built unchanged.
 */
#include "async.h"
#include "client.h"
#include "connections.h"
#include "kex.h"
#include "logger.h"
#include "memutils.h"
#include "server.h"
#include "satpcredential.h"
#include "socketbase.h"
#include "socketclient.h"
#include <stdio.h>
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
	satppa_fault_worker_array /*!< Fail worker-array allocation after pool initialization. */
} satppa_fault;

/*! \brief Current fixture fault, set only while no workers exist. */
static satppa_fault m_fault;
/*! \brief Number of ordinary allocation calls observed during the fixture. */
static size_t m_allocations;
/*! \brief Number of native client connect-attempt calls observed. */
static size_t m_connects;
/*! \brief Owned peer endpoint for the disposable connection fixture, -1 if absent. */
static int m_peer = -1;

/*! \brief Real ordinary allocator. \param length Requested bytes. \return Owned allocation or NULL. */
void* __real_qsc_memutils_malloc(size_t length);

/*! \brief Inject one selected allocation failure. \param length Requested bytes. \return Owned allocation or NULL. */
void* __wrap_qsc_memutils_malloc(size_t length)
{
	++m_allocations;

	if ((m_fault == satppa_fault_first_alloc && m_allocations == 1U) ||
		((m_fault == satppa_fault_second_alloc || m_fault == satppa_fault_worker_array) && m_allocations == 2U))
	{
		return NULL;
	}

	return __real_qsc_memutils_malloc(length);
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

	if (m_fault == satppa_fault_leaf && socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0)
	{
		sock->connection = fd[0U];
		sock->connection_status = qsc_socket_state_connected;
		m_peer = fd[1U];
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

	satp_logger_dispose();
	printf("Summary: %u passed, %u failed\n", passed, 16U - passed);
	return passed == 16U ? 0 : 1;
}
