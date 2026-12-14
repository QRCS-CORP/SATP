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

/*! \file satplivetest.c
 * \brief Linux-only positive SATP loopback qualification using separate processes.
 * \details Run only on an isolated test host with an unused native SATP listener port.
 * Fresh credentials remain in memory; the native listener binds its usual wildcard address.
 */
#include "client.h"
#include "server.h"
#include "satpcredential.h"
#include "logger.h"
#include "async.h"
#include "memutils.h"
#include "intutils.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

/*! \brief Public synthetic binary message length. */
#define SATPLIVE_SMALL_SIZE 8U
/*! \brief Polling interval for the bounded application-side waits, in milliseconds. */
#define SATPLIVE_POLL_MS 20U
/*! \brief Number of intervals allowed for an echo or child shutdown. */
#define SATPLIVE_POLL_COUNT 250U

/*! \brief Expected public test identity, initialized before the child starts. */
static const uint8_t m_identity[SATP_DID_SIZE] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U };
/*! \brief Public binary fixture; deliberately contains zero bytes. */
static uint8_t m_payload[SATP_PLAINTEXT_MAX];
/*! \brief Disposable SCB verifier; server process only during the live test. */
static uint8_t m_verifier[SATP_HASH_SIZE];
/*! \brief Count of successfully received test messages, atomically accessed within each process. */
static volatile int32_t m_received;
/*! \brief Indicates an application-side test failure, atomically accessed. */
static volatile bool m_failed;
/*! \brief Indicates successful application admission in the server process. */
static volatile bool m_admitted;

/*! \brief Send one normal protected application message through the borrowed connection.
 * \param cns Borrowed connection with exclusive transmit ownership during callback.
 * \param message Readable test message of length bytes.
 * \param length Message size, at most SATP_PLAINTEXT_MAX.
 * \return True only if the native record is created and fully transmitted.
 */
static bool satplive_send(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	uint8_t body[SATP_MESSAGE_MAX] = { 0U };
	uint8_t stream[SATP_MESSAGE_MAX + SATP_HEADER_SIZE] = { 0U };
	satp_network_packet packet = { 0 };
	size_t count;
	bool res;

	/* Both native client and listener connections must meet the ISA alignment. */
	if (cns == NULL || ((uintptr_t)cns % (uintptr_t)QSC_SIMD_ALIGNMENT) != 0U)
	{
		return false;
	}

	packet.pmessage = body;
	res = satp_encrypt_packet(cns, message, length, &packet) == satp_error_none;

	if (res == true)
	{
		count = satp_packet_to_stream(&packet, stream);
		res = count != 0U && qsc_socket_send_all(&cns->target, stream, count, qsc_socket_send_flag_none) == count;
	}

	return res;
}

/*! \brief Validate the ordinary test message sequence and public payload.
 * \param message Borrowed authenticated data.
 * \param length Number of readable bytes.
 * \return True for the next expected test message.
 */
static bool satplive_message_matches(const uint8_t* message, size_t length)
{
	int32_t count;
	size_t expected;

	count = qsc_async_atomic_int32_load(&m_received);
	expected = count == 0 ? SATPLIVE_SMALL_SIZE : SATP_PLAINTEXT_MAX;

	return message != NULL && count >= 0 && count < 2 && length == expected && qsc_memutils_are_equal(message, m_payload, length);
}

/*! \brief Admit the one freshly provisioned test device using the native verifier.
 * \param cns Borrowed connection during admission, not retained.
 * \param message Borrowed native authentication record.
 * \param length Number of readable authentication bytes.
 * \return True only for the disposable test identity and verifier.
 */
static bool satplive_authenticate(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	bool res;

	(void)cns;
	res = message != NULL && length == SATP_DID_SIZE + SATP_HASH_SIZE &&
		qsc_memutils_are_equal(message, m_identity, sizeof(m_identity)) &&
		satp_server_passphrase_hash_verify(m_verifier, (const char*)message + SATP_DID_SIZE, SATP_HASH_SIZE);
	qsc_async_atomic_bool_store(&m_admitted, res);

	return res;
}

/*! \brief Echo ordinary authenticated test data using the server callback's borrowed connection.
 * \param cns Borrowed connection during the callback; not retained.
 * \param message Borrowed authenticated data.
 * \param length Number of readable bytes.
 */
static void satplive_server_receive(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	if (satplive_message_matches(message, length) == true && satplive_send(cns, message, length) == true)
	{
		(void)qsc_async_atomic_int32_increment(&m_received);
	}
	else
	{
		qsc_async_atomic_bool_store(&m_failed, true);
	}
}

/*! \brief Request cooperative listener shutdown after the client disconnects.
 * \param cns Borrowed connection during notification; never closed or retained here.
 */
static void satplive_server_disconnect(satp_connection_state* cns)
{
	(void)cns;
	satp_server_quit();
}

/*! \brief Check a received echo without accessing or retaining the connection.
 * \param cns Borrowed connection during callback.
 * \param message Borrowed authenticated data.
 * \param length Number of readable bytes.
 */
static void satplive_client_receive(satp_connection_state* cns, const uint8_t* message, size_t length)
{
	(void)cns;

	if (satplive_message_matches(message, length) == true)
	{
		(void)qsc_async_atomic_int32_increment(&m_received);
	}
	else
	{
		qsc_async_atomic_bool_store(&m_failed, true);
	}
}

/*! \brief Wait for the required echo count, without retaining a borrowed pointer.
 * \param count Required received-message count.
 * \return True on timely agreement; false on timeout or recorded application failure.
 */
static bool satplive_wait_echo(int32_t count)
{
	for (size_t i = 0U; i < SATPLIVE_POLL_COUNT; ++i)
	{
		if (qsc_async_atomic_bool_load(&m_failed) == true || qsc_async_atomic_int32_load(&m_received) >= count)
		{
			break;
		}

		qsc_async_thread_sleep(SATPLIVE_POLL_MS);
	}

	return qsc_async_atomic_bool_load(&m_failed) == false && qsc_async_atomic_int32_load(&m_received) == count;
}

/*! \brief Send two ordinary records and return only after their echoes or a bounded wait.
 * \param cns Borrowed connection with exclusive transmit ownership; not retained or closed.
 */
static void satplive_client_send(satp_connection_state* cns)
{
	if (satplive_send(cns, m_payload, SATPLIVE_SMALL_SIZE) == false || satplive_wait_echo(1) == false ||
		satplive_send(cns, m_payload, sizeof(m_payload)) == false || satplive_wait_echo(2) == false)
	{
		qsc_async_atomic_bool_store(&m_failed, true);
	}
}

/*! \brief Wait for the child to finish native shutdown; forcibly reap only on failed qualification.
 * \param child Owned positive child process identifier.
 * \return True only for a normal zero exit.
 */
static bool satplive_wait_child(pid_t child)
{
	int status;
	pid_t res;

	status = 0;

	for (size_t i = 0U; i < SATPLIVE_POLL_COUNT; ++i)
	{
		res = waitpid(child, &status, WNOHANG);

		if (res == child)
		{
			return WIFEXITED(status) && WEXITSTATUS(status) == 0;
		}
		else if (res < 0 && errno != EINTR)
		{
			return false;
		}

		qsc_async_thread_sleep(SATPLIVE_POLL_MS);
	}

	(void)kill(child, SIGKILL);

	do
	{
		res = waitpid(child, &status, 0);
	}
	while (res < 0 && errno == EINTR);

	return false;
}

/*! \brief Exercise one native positive live session in separate Linux processes.
 * \param ipv6 Select IPv6 loopback instead of IPv4 loopback.
 * \return True only on admission, two exact echoes, client return and cooperative server return.
 * \note The native server binds its normal wildcard address and port. Run only in an isolated environment.
 * A one-second listener startup allowance is used; this is not a readiness or latency guarantee.
 */
static bool satplive_session(bool ipv6)
{
	const uint8_t mid[SATP_MID_SIZE] = { 1U, 2U };
	const uint8_t sid[SATP_SID_SIZE] = { 1U, 2U, 3U, 4U };
	char pass[SATP_HASH_SIZE] = { 0 };
	satp_master_key master = { 0 };
	satp_server_key server = { 0 };
	satp_device_key device = { 0 };
	qsc_ipinfo_ipv4_address addr4;
	qsc_ipinfo_ipv6_address addr6;
	satp_errors err;
	pid_t child;
	pid_t owner;
	bool res;
	bool serverres;

	res = satp_generate_master_key(&master, mid) && satp_generate_server_key(&server, &master, sid) &&
		satp_generate_device_key_checked(&device, &server, m_identity) && satp_server_passphrase_generate_checked(pass, sizeof(pass)) &&
		satp_server_passphrase_hash_generate_checked(m_verifier, pass, sizeof(pass));
	qsc_memutils_secure_erase(&master, sizeof(master));

	if (res == true)
	{
		for (size_t i = 0U; i < sizeof(m_payload); ++i)
		{
			m_payload[i] = (uint8_t)(i & 255U);
		}

		qsc_async_atomic_int32_store(&m_received, 0);
		qsc_async_atomic_bool_store(&m_failed, false);
		qsc_async_atomic_bool_store(&m_admitted, false);
		device.spass = (uint8_t*)pass;
		owner = getpid();
		child = fork();

		if (child == 0)
		{
			/* The child must not survive termination of the parent test process. */
			if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != owner)
			{
				_exit(1);
			}

			qsc_memutils_secure_erase(&device, sizeof(device));
			qsc_memutils_secure_erase(pass, sizeof(pass));
			satp_logger_initialize("");

			if (ipv6 == true)
			{
				err = satp_server_start_ipv6(&server, &satplive_server_receive, &satplive_server_disconnect, &satplive_authenticate);
			}
			else
			{
				err = satp_server_start_ipv4(&server, &satplive_server_receive, &satplive_server_disconnect, &satplive_authenticate);
			}

			res = err == satp_error_none && qsc_async_atomic_bool_load(&m_admitted) == true &&
				qsc_async_atomic_bool_load(&m_failed) == false && qsc_async_atomic_int32_load(&m_received) == 2;
			printf("  listener return status: %d; admitted: %d; echoed: %d\n", (int)err,
				(int)qsc_async_atomic_bool_load(&m_admitted), (int)qsc_async_atomic_int32_load(&m_received));
			(void)fflush(stdout);
			qsc_memutils_secure_erase(&server, sizeof(server));
			qsc_memutils_secure_erase(m_verifier, sizeof(m_verifier));
			satp_logger_dispose();
			_exit(res == true ? 0 : 1);
		}
		else if (child > 0)
		{
			qsc_memutils_secure_erase(&server, sizeof(server));
			qsc_memutils_secure_erase(m_verifier, sizeof(m_verifier));
			qsc_async_thread_sleep(1000U);
			satp_logger_initialize("");

			if (ipv6 == true)
			{
				addr6 = qsc_ipinfo_ipv6_address_loopback();
				err = satp_client_connect_ipv6(&device, &addr6, SATP_SERVER_PORT, &satplive_client_send, &satplive_client_receive);
			}
			else
			{
				addr4 = qsc_ipinfo_ipv4_address_loopback();
				err = satp_client_connect_ipv4(&device, &addr4, SATP_SERVER_PORT, &satplive_client_send, &satplive_client_receive);
			}

			res = err == satp_error_none && qsc_async_atomic_bool_load(&m_failed) == false && qsc_async_atomic_int32_load(&m_received) == 2;
			printf("  client return status: %d; received echoes: %d\n", (int)err, (int)qsc_async_atomic_int32_load(&m_received));
			serverres = satplive_wait_child(child);
			res = res && serverres;
			satp_logger_dispose();
		}
		else
		{
			res = false;
		}
	}

	qsc_memutils_secure_erase(&server, sizeof(server));
	qsc_memutils_secure_erase(&device, sizeof(device));
	qsc_memutils_secure_erase(pass, sizeof(pass));
	qsc_memutils_secure_erase(m_verifier, sizeof(m_verifier));

	return res;
}

/*! \brief Positive IPv4 native live-session regression.
 * \return True if the live session and cooperative shutdown succeed.
 */
static bool satplive_ipv4(void)
{
	return satplive_session(false);
}

/*! \brief Positive IPv6 native live-session regression.
 * \return True if the live session and cooperative shutdown succeed.
 */
static bool satplive_ipv6(void)
{
	return satplive_session(true);
}

/*! \brief Execute independent IPv4 and IPv6 tests sequentially.
 * \return Zero only when both groups pass.
 */
int main(void)
{
	int passed;

	passed = 0;
	printf("SATP-03B Linux native live regression | disposable credentials | no external peers\n");
	(void)fflush(stdout);

	if (satplive_ipv4() == true)
	{
		printf("[PASS] SATP03B-01 IPv4 binary and maximum-size echo; cooperative shutdown\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP03B-01 IPv4 session or cooperative shutdown\n");
	}

	(void)fflush(stdout);

	if (satplive_ipv6() == true)
	{
		printf("[PASS] SATP03B-02 IPv6 binary and maximum-size echo; cooperative shutdown\n");
		++passed;
	}
	else
	{
		printf("[FAIL] SATP03B-02 IPv6 session or cooperative shutdown\n");
	}

	printf("Summary: %d passed, %d failed\n", passed, 2 - passed);

	return passed == 2 ? 0 : 1;
}
