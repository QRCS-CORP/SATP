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

/*! \file coverage_residual.c
 * \brief Targeted native coverage regression for previously unexecuted SATP paths.
 * \details Linux campaign-only, disposable in-process credentials and local socket pairs.
 */
#include "client.h"
#include "connections.h"
#include "kex.h"
#include "logger.h"
#include "satpcredential.h"
#include "satpcipher.h"
#include "server.h"
#include "intutils.h"
#include "memutils.h"
#include "stringutils.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/*! \brief Create a bounded, private connected socket pair.
 * \param left Writable owner of one endpoint.
 * \param right Writable owner of the other endpoint.
 * \return True on success; both descriptors are closed on setup failure.
 */
static bool satppa_socket_pair(qsc_socket* left, qsc_socket* right)
{
	struct timeval timeout = { 2, 0 };
	int fd[2U];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
	{
		return false;
	}

	if (setsockopt(fd[0U], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
		setsockopt(fd[1U], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0)
	{
		(void)close(fd[0U]);
		(void)close(fd[1U]);
		return false;
	}

	left->connection = fd[0U];
	left->connection_status = qsc_socket_state_connected;
	right->connection = fd[1U];
	right->connection_status = qsc_socket_state_connected;

	return true;
}

/*! \brief Verify slot ownership, exhaustion, inactive clearing, and reuse.
 * \return True when reserved slots survive clear and released state is erased.
 */
static bool satppa_pool_lifecycle(void)
{
	satp_connection_state* first;
	satp_connection_state* second;
	bool res;

	res = satp_connections_available() == 0U && satp_connections_full() == true &&
		satp_connections_active(0U) == false && satp_connections_get(0U) == NULL &&
		satp_connections_index(0U) == NULL && satp_connections_next() == NULL;

	if (satp_connections_initialize(2U) == false)
	{
		return false;
	}

	first = satp_connections_next();
	second = satp_connections_next();

	if (first != NULL && second != NULL)
	{
		first->txseq = 17U;
		second->rxseq = 29U;
		satp_connections_clear();
		res = res && first != second && first->txseq == 17U && second->rxseq == 29U &&
			satp_connections_active(0U) == true && satp_connections_active(1U) == true &&
			satp_connections_active(2U) == false && satp_connections_available() == 0U &&
			satp_connections_full() == true && satp_connections_next() == NULL &&
			satp_connections_get(first->cid) == first && satp_connections_get(UINT32_MAX) == NULL &&
			satp_connections_index(2U) == NULL && satp_connections_initialize(2U) == false;
		satp_connections_reset(UINT32_MAX);
		satp_connections_reset(first->cid);
		res = res && first->txseq == 0U && first->target.connection == QSC_UNINITIALIZED_SOCKET &&
			satp_connections_active(first->cid) == false && satp_connections_available() == 1U &&
			satp_connections_full() == false && satp_connections_next() == first;
		satp_connections_reset(first->cid);
		satp_connections_reset(second->cid);
	}
	else
	{
		res = false;

		if (first != NULL)
		{
			satp_connections_reset(first->cid);
		}

		if (second != NULL)
		{
			satp_connections_reset(second->cid);
		}
	}

	satp_connections_dispose();
	return res && satp_connections_available() == 0U && satp_connections_get(0U) == NULL;
}

/*! \brief Verify plaintext network errors and reject invalid error metadata.
 * \return True when canonical error transmission and status validation agree.
 */
static bool satppa_plain_error(void)
{
	qsc_socket left = { 0U };
	qsc_socket right = { 0U };
	satp_network_packet pkt = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_ERROR_MESSAGE_SIZE] = { 0U };
	uint8_t body[SATP_ERROR_MESSAGE_SIZE] = { 0U };
	bool res;

	if (satppa_socket_pair(&left, &right) == false)
	{
		return false;
	}

	satp_send_network_error(&left, satp_error_authentication_failure);
	pkt.pmessage = body;
	res = qsc_socket_receive_all(&right, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire) &&
		satp_stream_to_packet_checked(wire, sizeof(wire), &pkt, sizeof(body)) == true &&
		pkt.flag == satp_flag_error_condition && pkt.sequence == SATP_ERROR_SEQUENCE &&
		satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_authentication_failure;
	body[0U] = satp_error_none;
	res = res && satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_invalid_request;
	body[0U] = satp_error_authentication_success;
	res = res && satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_invalid_request;
	body[0U] = UINT8_MAX;
	res = res && satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_invalid_request;
	pkt.msglen = 0U;
	res = res && satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_invalid_request;
	pkt.pmessage = NULL;
	res = res && satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_invalid_input;
	satp_packet_error_message(&pkt, satp_error_authentication_failure);
	res = res && pkt.pmessage == NULL && pkt.msglen == 0U;
	pkt.pmessage = body;
	satp_packet_header_create(&pkt, satp_flag_connect_response, 0U, 1U);
	pkt.utctime = 0U;
	res = res && satp_packet_header_validate(&pkt, satp_flag_connect_response, 0U, 1U) == satp_error_message_time_invalid;
	(void)qsc_socket_close_socket(&left);
	(void)qsc_socket_close_socket(&right);
	satp_send_network_error(&left, satp_error_authentication_failure);

	return res;
}

/*! \brief Initialize matching disposable send/receive cipher states.
 * \param tx Writable transmit state.
 * \param rx Writable receive state.
 */
static void satppa_error_initialize(satp_connection_state* tx, satp_connection_state* rx)
{
	uint8_t key[SATP_SKEY_SIZE] = { 0x31U };
	uint8_t nonce[SATP_NONCE_SIZE] = { 0x42U };
	satp_cipher_keyparams kp = { 0U };

	kp.key = key;
	kp.keylen = sizeof(key);
	kp.nonce = nonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
	kp.noncelen = sizeof(nonce);
#endif
	satp_cipher_initialize(&tx->txcpr, &kp, true);
	satp_cipher_initialize(&rx->rxcpr, &kp, false);
	tx->exflag = satp_flag_session_established;
	rx->exflag = satp_flag_session_established;
	qsc_memutils_secure_erase(key, sizeof(key));
	qsc_memutils_secure_erase(nonce, sizeof(nonce));
}

/*! \brief Check authenticated error closure and reject duplicate or damaged records.
 * \return True when a fresh error is accepted once and altered authentication fails.
 */
static bool satppa_encrypted_error(void)
{
	satp_connection_state tx = { 0U };
	satp_connection_state rx = { 0U };
	qsc_socket peer = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U] = { 0U };
	satp_errors err;
	bool res;

	if (satppa_socket_pair(&tx.target, &peer) == false)
	{
		return false;
	}

	satppa_error_initialize(&tx, &rx);
	satp_connection_close(&tx, satp_error_authentication_failure, true);
	res = tx.target.connection == QSC_UNINITIALIZED_SOCKET &&
		qsc_socket_receive_all(&peer, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire) &&
		satp_decrypt_error_message(&err, &rx, wire) == true && err == satp_error_authentication_failure && rx.rxseq == 1U;
	res = res && satp_decrypt_error_message(&err, &rx, wire) == false && rx.rxseq == 1U &&
		satp_decrypt_error_message(NULL, &rx, wire) == false;
	satp_cipher_dispose(&tx.txcpr);
	satp_cipher_dispose(&rx.rxcpr);
	(void)qsc_socket_close_socket(&peer);

	qsc_memutils_clear(&tx, sizeof(tx));
	qsc_memutils_clear(&rx, sizeof(rx));
	satppa_error_initialize(&tx, &rx);
	wire[sizeof(wire) - 1U] ^= 1U;
	res = res && satp_decrypt_error_message(&err, &rx, wire) == false && rx.rxseq == 0U;
	satp_cipher_dispose(&tx.txcpr);
	satp_cipher_dispose(&rx.rxcpr);

	return res;
}

/*! \brief Check unestablished and exhausted-sequence close behavior.
 * \return True when a pre-session error is one byte and exhausted state sends no record.
 */
static bool satppa_close_boundaries(void)
{
	satp_connection_state state = { 0U };
	qsc_socket peer = { 0U };
	satp_network_packet pkt = { 0U };
	uint8_t wire[SATP_HEADER_SIZE + 1U] = { 0U };
	bool res;

	if (satppa_socket_pair(&state.target, &peer) == false)
	{
		return false;
	}

	satp_connection_close(&state, satp_error_authentication_failure, true);
	res = qsc_socket_receive_all(&peer, wire, sizeof(wire), qsc_socket_receive_flag_none) == sizeof(wire);
	satp_packet_header_deserialize(wire, &pkt);
	res = res && pkt.flag == satp_flag_error_condition && pkt.msglen == 1U &&
		pkt.sequence == 1U && wire[SATP_HEADER_SIZE] == satp_error_authentication_failure;
	(void)qsc_socket_close_socket(&peer);

	if (satppa_socket_pair(&state.target, &peer) == false)
	{
		return false;
	}

	state.txseq = UINT64_MAX;
	satp_client_connection_close(&state, satp_error_authentication_failure);
	res = res && recv(peer.connection, wire, sizeof(wire), 0) == 0 && state.txseq == 0U;
	(void)qsc_socket_close_socket(&peer);
	satp_client_connection_close(NULL, satp_error_authentication_failure);
	return res;
}

/*! \brief Verify rejection of an incomplete native key exchange with no admitted identity.
 * \return True when a closed peer produces receive failure and clears candidate identity.
 */
static bool satppa_incomplete_exchange(void)
{
	satp_kex_server_state server = { 0U };
	satp_connection_state state = { 0U };
	qsc_socket peer = { 0U };
	uint8_t identity[SATP_DID_SIZE] = { 0xA5U };
	bool res;

	if (satppa_socket_pair(&state.target, &peer) == false)
	{
		return false;
	}

	(void)qsc_socket_shut_down(&peer, qsc_socket_shut_down_flag_send);
	res = satp_kex_server_key_exchange_bound(&server, &state, identity) == satp_error_receive_failure &&
		qsc_memutils_zeroed(identity, sizeof(identity)) == true && state.exflag != satp_flag_session_established;
	(void)qsc_socket_close_socket(&state.target);
	(void)qsc_socket_close_socket(&peer);

	return res;
}

/*! \brief Callback for invalid-credential cases; must not be invoked.
 * \param state Borrowed connection; not accessed.
 */
static void satppa_unused_send(satp_connection_state* state)
{
	(void)state;
	abort();
}

/*! \brief Callback for invalid-credential cases; must not be invoked.
 * \param state Borrowed connection; not accessed.
 * \param message Borrowed message; not accessed.
 * \param length Message size in bytes.
 */
static void satppa_unused_receive(satp_connection_state* state, const uint8_t* message, size_t length)
{
	(void)state;
	(void)message;
	(void)length;
	abort();
}

/*! \brief Admission callback for invalid-credential cases; must not be invoked.
 * \param state Borrowed connection; not accessed.
 * \param message Borrowed message; not accessed.
 * \param length Message size in bytes.
 * \return Never returns.
 */
static bool satppa_unused_auth(satp_connection_state* state, const uint8_t* message, size_t length)
{
	(void)state;
	(void)message;
	(void)length;
	abort();
}

/*! \brief Confirm expired credentials and incomplete configuration are rejected before I/O.
 * \return True if both native address families preserve the rejection contract.
 */
static bool satppa_credential_rejection(void)
{
	satp_server_key server = { 0U };
	satp_device_key device = { 0U };
	qsc_ipinfo_ipv4_address ip4 = qsc_ipinfo_ipv4_address_loopback();
	qsc_ipinfo_ipv6_address ip6 = qsc_ipinfo_ipv6_address_loopback();
	uint8_t verifier[SATP_HASH_SIZE] = { 0xA5U };
	char pass[SATP_HASH_SIZE] = { 0U };
	bool res;

	satp_logger_initialize("");
	res = satp_server_start_ipv4(&server, &satppa_unused_receive, NULL, &satppa_unused_auth) == satp_error_key_expired &&
		satp_server_start_ipv6(&server, &satppa_unused_receive, NULL, &satppa_unused_auth) == satp_error_key_expired &&
		satp_client_connect_ipv4(&device, &ip4, SATP_SERVER_PORT, &satppa_unused_send, &satppa_unused_receive) == satp_error_key_expired &&
		satp_client_connect_ipv6(&device, &ip6, SATP_SERVER_PORT, &satppa_unused_send, &satppa_unused_receive) == satp_error_key_expired;
	device.expiration = UINT64_MAX;
	res = res && satp_client_connect_ipv4(&device, &ip4, 0U, &satppa_unused_send, &satppa_unused_receive) == satp_error_invalid_input &&
		satp_client_connect_ipv6(&device, &ip6, 0U, &satppa_unused_send, &satppa_unused_receive) == satp_error_invalid_input;
	satp_server_passphrase_hash_generate(verifier, pass, 1U);
	res = res && qsc_memutils_zeroed(verifier, sizeof(verifier)) == true &&
		satp_server_passphrase_hash_verify(verifier, pass, 1U) == false;
	satp_server_passphrase_generate(pass, sizeof(pass));

	for (size_t i = 0U; i < sizeof(pass); ++i)
	{
		if (pass[i] <= 32 || pass[i] >= 127)
		{
			res = false;
		}
	}

	qsc_memutils_secure_erase(pass, sizeof(pass));
	qsc_memutils_secure_erase(verifier, sizeof(verifier));
	satp_logger_dispose();
	return res;
}

/*! \brief Verify isolated diagnostic write/read/reset and rejection boundaries.
 * \return True when disposable logs contain the expected nonsecret marker and reset removes it.
 */
static bool satppa_logger_lifecycle(void)
{
	char directory[] = "satp-pa-log-XXXXXX";
	char path[QSC_SYSTEM_MAX_PATH] = { 0U };
	char buf[4096U] = { 0U };
	char large[SATP_LOGGING_MESSAGE_MAX + 2U] = { 0U };
	size_t initial;
	bool res;

	if (mkdtemp(directory) == NULL)
	{
		return false;
	}

	(void)snprintf(path, sizeof(path), "%s/diagnostic.log", directory);
	satp_logger_initialize(path);
	initial = satp_logger_size();
	res = satp_logger_exists() == true && initial > 0U &&
		satp_logger_write("SATP-PA-COV07 fixture marker") == true &&
		satp_logger_write(NULL) == false && satp_logger_write("") == false;
	for (size_t i = 0U; i < sizeof(large) - 1U; ++i)
	{
		large[i] = 'X';
	}

	res = res && satp_logger_write(large) == false;
	satp_log_message(satp_messages_listener_fail);
	satp_log_write(satp_messages_receive_fail, "fixture");
	satp_log_error(satp_messages_receive_fail, qsc_socket_exception_success, "fixture");
	satp_logger_read(buf, sizeof(buf));
	res = res && satp_logger_size() > initial && qsc_stringutils_string_contains(buf, "SATP-PA-COV07 fixture marker") == true;
	satp_logger_print();
	satp_logger_reset();
	satp_logger_read(buf, sizeof(buf));
	res = res && qsc_stringutils_string_contains(buf, "SATP-PA-COV07 fixture marker") == false;
	satp_logger_initialize("");
	res = res && satp_logger_exists() == false && satp_logger_write("disabled") == false && satp_logger_size() == 0U;
	satp_logger_dispose();
	(void)unlink(path);
	(void)rmdir(directory);
	return res;
}

/*! \brief Execute each named regression sequentially; nonzero on any failure.
 * \return Zero only when every test passes.
 */
int main(void)
{
	unsigned int passed = 0U;
	printf("SATP PA coverage residual qualification | %s | disposable local fixtures\n", SATP_CONFIG_STRING);

	if (satppa_pool_lifecycle() == true)
	{
		printf("[PASS] SATP-PA-COV01 connection pool ownership exhaustion and reuse\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV01 connection pool ownership exhaustion and reuse invariant failed\n");
	}

	if (satppa_plain_error() == true)
	{
		printf("[PASS] SATP-PA-COV02 plaintext error wire and metadata rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV02 plaintext error wire and metadata rejection invariant failed\n");
	}

	if (satppa_encrypted_error() == true)
	{
		printf("[PASS] SATP-PA-COV03 authenticated close error duplicate and tag rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV03 authenticated close error duplicate and tag rejection invariant failed\n");
	}

	if (satppa_close_boundaries() == true)
	{
		printf("[PASS] SATP-PA-COV04 pre-session close and sequence exhaustion\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV04 pre-session close and sequence exhaustion invariant failed\n");
	}

	if (satppa_incomplete_exchange() == true)
	{
		printf("[PASS] SATP-PA-COV05 incomplete key exchange identity clearing\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV05 incomplete key exchange identity clearing invariant failed\n");
	}

	if (satppa_credential_rejection() == true)
	{
		printf("[PASS] SATP-PA-COV06 expired credential and incomplete configuration rejection\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV06 expired credential and incomplete configuration rejection invariant failed\n");
	}

	if (satppa_logger_lifecycle() == true)
	{
		printf("[PASS] SATP-PA-COV07 diagnostic file lifecycle and bounds\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP-PA-COV07 diagnostic file lifecycle and bounds invariant failed\n");
	}

	printf("Summary: %u passed, %u failed\n", passed, 7U - passed);
	return passed == 7U ? 0 : 1;
}
