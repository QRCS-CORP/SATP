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

/*! \file satptest.c
 * \brief Local native regression harness using disposable test data only.
 * \details Tests execute sequentially; no external peers or production credentials.
 */
#include "satp.h"
#include "satpcipher.h"
#include "satpcredential.h"
#include "connections.h"
#include "logger.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"
#include "server.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*! \brief Print a nonsecret failure diagnostic.
 * \param message Borrowed null-terminated message.
 * \return False.
 */
static bool satptest_failure(const char* message)
{
	qsc_consoleutils_print_line(message);
	return false;
}

/*! \brief Check native profile and record dimensions against the baseline.
 * \return True on agreement.
 */
static bool satptest_configuration(void)
{
	bool res;

	res = SATP_HEADER_SIZE == 21U && SATP_MKEY_ENCODED_SIZE == 42U && SATP_SKEY_ENCODED_SIZE == 76U &&
		SATP_DKEY_ENCODED_SIZE == 32824U && SATP_KEY_TREE_COUNT == 1024U && SATP_MESSAGE_MAX == 65557U;
#if defined(SATP_USE_RCS_ENCRYPTION)
	res = res && SATP_MACTAG_SIZE == 32U && SATP_NONCE_SIZE == 32U && SATP_PLAINTEXT_MAX == 65525U;
#else
	res = res && SATP_MACTAG_SIZE == 16U && SATP_NONCE_SIZE == 16U && SATP_PLAINTEXT_MAX == 65541U;
#endif
	return res ? true : satptest_failure("  SATP03-01.1: configuration dimension mismatch");
}

/*! \brief Verify a fixed public header and a complete three-byte packet round trip.
 * \return True when serialized bytes and decoded fields agree.
 */
static bool satptest_packet_format(void)
{
	const uint8_t expected[SATP_HEADER_SIZE] = { 4U, 3U, 0U, 0U, 0U, 8U, 7U, 6U, 5U, 4U, 3U, 2U, 1U, 24U, 23U, 22U, 21U, 20U, 19U, 18U, 17U };
	uint8_t body[3U] = { 0U, 127U, 255U };
	uint8_t received[3U] = { 0U };
	uint8_t stream[SATP_HEADER_SIZE + sizeof(body)] = { 0U };
	satp_network_packet tx = { 0 };
	satp_network_packet rx = { 0 };
	bool res;

	tx.flag = (uint8_t)satp_flag_encrypted_message;
	tx.msglen = (uint32_t)sizeof(body);
	tx.sequence = UINT64_C(0x0102030405060708);
	tx.utctime = UINT64_C(0x1112131415161718);
	tx.pmessage = body;
	rx.pmessage = received;
	res = satp_packet_to_stream(&tx, stream) == sizeof(stream) && qsc_memutils_are_equal(stream, expected, sizeof(expected));

	if (res == true)
	{
		satp_stream_to_packet(stream, &rx);
		res = rx.flag == tx.flag && rx.msglen == tx.msglen && rx.sequence == tx.sequence && rx.utctime == tx.utctime &&
			qsc_memutils_are_equal(body, received, sizeof(body));
	}

	return res ? true : satptest_failure("  SATP03-02.1: header or body mismatch");
}

/*! \brief Test disposable authority issuance and fixed-record serialization.
 * \return True on successful issuance and serialized record agreement.
 */
static bool satptest_authority(void)
{
	const uint8_t mid[SATP_MID_SIZE] = { 1U, 2U };
	const uint8_t sid[SATP_SID_SIZE] = { 1U, 2U, 3U, 4U };
	uint8_t m1[SATP_MKEY_ENCODED_SIZE] = { 0U };
	uint8_t m2[SATP_MKEY_ENCODED_SIZE] = { 0U };
	uint8_t s1[SATP_SKEY_ENCODED_SIZE] = { 0U };
	uint8_t s2[SATP_SKEY_ENCODED_SIZE] = { 0U };
	satp_master_key master = { 0 };
	satp_master_key mastercopy = { 0 };
	satp_server_key server = { 0 };
	satp_server_key servercopy = { 0 };
	bool res;

	res = satp_generate_master_key(&master, mid) && satp_generate_server_key(&server, &master, sid);

	if (res == true)
	{
		satp_serialize_master_key(m1, &master);
		satp_deserialize_master_key(&mastercopy, m1);
		satp_serialize_master_key(m2, &mastercopy);
		satp_serialize_server_key(s1, &server);
		satp_deserialize_server_key(&servercopy, s1);
		satp_serialize_server_key(s2, &servercopy);
		res = qsc_memutils_are_equal(m1, m2, sizeof(m1)) && qsc_memutils_are_equal(s1, s2, sizeof(s1)) &&
			qsc_memutils_are_equal(master.mid, mid, sizeof(mid)) && qsc_memutils_are_equal(server.sid, sid, sizeof(sid)) &&
			master.expiration == server.expiration && satp_credential_expiration_valid(server.expiration);
	}

	qsc_memutils_secure_erase(m1, sizeof(m1));
	qsc_memutils_secure_erase(m2, sizeof(m2));
	qsc_memutils_secure_erase(s1, sizeof(s1));
	qsc_memutils_secure_erase(s2, sizeof(s2));
	qsc_memutils_secure_erase(&master, sizeof(master));
	qsc_memutils_secure_erase(&mastercopy, sizeof(mastercopy));
	qsc_memutils_secure_erase(&server, sizeof(server));
	qsc_memutils_secure_erase(&servercopy, sizeof(servercopy));
	return res ? true : satptest_failure("  SATP03-03.1: authority issuance or encoding failed");
}

/*! \brief Test in-memory device issuance, serialization and full inventory exhaustion.
 * \return True on successful lifecycle and final erasure of inventory.
 */
static bool satptest_device_inventory(void)
{
	const uint8_t mid[SATP_MID_SIZE] = { 1U, 2U };
	const uint8_t sid[SATP_SID_SIZE] = { 1U, 2U, 3U, 4U };
	const uint8_t did[SATP_DID_SIZE] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U };
	satp_master_key master = { 0 };
	satp_server_key server = { 0 };
	satp_device_key* device;
	satp_device_key* copy;
	uint8_t* record;
	uint8_t* roundtrip;
	bool res;

	device = qsc_memutils_malloc(sizeof(*device));
	copy = qsc_memutils_malloc(sizeof(*copy));
	record = qsc_memutils_malloc(SATP_DKEY_ENCODED_SIZE);
	roundtrip = qsc_memutils_malloc(SATP_DKEY_ENCODED_SIZE);
	res = device != NULL && copy != NULL && record != NULL && roundtrip != NULL;

	if (res == true)
	{
		qsc_memutils_clear(copy, sizeof(*copy));
		res = satp_generate_master_key(&master, mid) && satp_generate_server_key(&server, &master, sid) &&
			satp_generate_device_key_checked(device, &server, did);

		if (res == true)
		{
			satp_serialize_device_key(record, device);
			satp_deserialize_device_key(copy, record);
			satp_serialize_device_key(roundtrip, copy);
			res = qsc_memutils_are_equal(record, roundtrip, SATP_DKEY_ENCODED_SIZE) && copy->expiration == server.expiration && copy->spass == NULL;
		}

		for (size_t i = 0U; i < SATP_KEY_TREE_COUNT && res == true; ++i)
		{
			res = satp_increment_device_key(record);
		}

		if (res == true)
		{
			res = !satp_increment_device_key(record);
			satp_deserialize_device_key(copy, record);
			res = res && qsc_memutils_zeroed(copy->ktree, sizeof(copy->ktree));
		}
	}

	if (device != NULL)
	{
		qsc_memutils_secure_erase(device, sizeof(*device));
		qsc_memutils_alloc_free(device);
	}

	if (copy != NULL)
	{
		qsc_memutils_secure_erase(copy, sizeof(*copy));
		qsc_memutils_alloc_free(copy);
	}

	if (record != NULL)
	{
		qsc_memutils_secure_erase(record, SATP_DKEY_ENCODED_SIZE);
		qsc_memutils_alloc_free(record);
	}

	if (roundtrip != NULL)
	{
		qsc_memutils_secure_erase(roundtrip, SATP_DKEY_ENCODED_SIZE);
		qsc_memutils_alloc_free(roundtrip);
	}

	qsc_memutils_secure_erase(&master, sizeof(master));
	qsc_memutils_secure_erase(&server, sizeof(server));
	return res ? true : satptest_failure("  SATP03-04.1: inventory allocation, encoding or consumption failed");
}

/*! \brief Test current and expired credential metadata using local UTC.
 * \return True when validity statuses agree.
 */
static bool satptest_validity(void)
{
	uint64_t now;
	bool res;

	now = qsc_timestamp_epochtime_seconds();
	res = now > 1U && now < UINT64_MAX - 3600U && satp_credential_expiration_valid(now + 3600U) &&
		!satp_credential_expiration_valid(now - 1U) && !satp_credential_expiration_valid(0U);
	return res ? true : satptest_failure("  SATP03-05.1: clock or validity contract failed");
}

/*! \brief Check generation and verification of a disposable passphrase.
 * \return True if generation, derivation and verification succeed.
 */
static bool satptest_passphrase(void)
{
	char pass[SATP_HASH_SIZE] = { 0 };
	uint8_t verifier[SATP_HASH_SIZE] = { 0U };
	bool res;

	res = satp_server_passphrase_generate_checked(pass, sizeof(pass)) &&
		satp_server_passphrase_hash_generate_checked(verifier, pass, sizeof(pass)) &&
		satp_server_passphrase_hash_verify(verifier, pass, sizeof(pass));
	qsc_memutils_secure_erase(pass, sizeof(pass));
	qsc_memutils_secure_erase(verifier, sizeof(verifier));
	return res ? true : satptest_failure("  SATP03-06.1: passphrase or verifier agreement failed");
}

/*! \brief Check ordinary local record round trips with public test material.
 * \return True if three successive records agree at the selected lengths.
 * \note This is not a known-answer test or a live session test.
 */
static bool satptest_record_roundtrip(void)
{
	uint8_t key[SATP_SKEY_SIZE] = { 1U };
	uint8_t txnonce[SATP_NONCE_SIZE] = { 2U };
	uint8_t rxnonce[SATP_NONCE_SIZE] = { 2U };
	satp_cipher_keyparams params = { 0 };
	satp_connection_state tx = { 0 };
	satp_connection_state rx = { 0 };
	satp_network_packet packet = { 0 };
	const size_t lengths[3U] = { 1U, 1500U, SATP_PLAINTEXT_MAX };
	uint8_t* message;
	uint8_t* output;
	uint8_t* cipher;
	size_t outlen;
	bool res;

	message = qsc_memutils_malloc(SATP_PLAINTEXT_MAX);
	output = qsc_memutils_malloc(SATP_PLAINTEXT_MAX);
	cipher = qsc_memutils_malloc(SATP_MESSAGE_MAX);
	res = message != NULL && output != NULL && cipher != NULL;

	if (res == true)
	{
		params.key = key;
		params.keylen = sizeof(key);
		params.nonce = txnonce;
#if !defined(SATP_USE_RCS_ENCRYPTION)
		params.noncelen = sizeof(txnonce);
#endif
		satp_cipher_initialize(&tx.txcpr, &params, true);
		params.nonce = rxnonce;
		satp_cipher_initialize(&rx.rxcpr, &params, false);
		tx.exflag = satp_flag_session_established;
		rx.exflag = satp_flag_session_established;
		packet.pmessage = cipher;

		for (size_t i = 0U; i < SATP_PLAINTEXT_MAX; ++i)
		{
			message[i] = (uint8_t)i;
		}

		for (size_t i = 0U; i < 3U && res == true; ++i)
		{
			outlen = 0U;
			res = satp_encrypt_packet(&tx, message, lengths[i], &packet) == satp_error_none &&
				satp_decrypt_packet(&rx, &packet, output, &outlen) == satp_error_none && outlen == lengths[i] &&
				qsc_memutils_are_equal(message, output, outlen);

			if (res == false)
			{
				printf("  SATP03-07.2: record %zu (%zu bytes) failed\n", i + 1U, lengths[i]);
			}
		}

		satp_cipher_dispose(&tx.txcpr);
		satp_cipher_dispose(&rx.rxcpr);
	}

	if (message != NULL)
	{
		qsc_memutils_secure_erase(message, SATP_PLAINTEXT_MAX);
		qsc_memutils_alloc_free(message);
	}

	if (output != NULL)
	{
		qsc_memutils_secure_erase(output, SATP_PLAINTEXT_MAX);
		qsc_memutils_alloc_free(output);
	}

	if (cipher != NULL)
	{
		qsc_memutils_secure_erase(cipher, SATP_MESSAGE_MAX);
		qsc_memutils_alloc_free(cipher);
	}

	return res ? true : satptest_failure("  SATP03-07.1: protected-record agreement failed");
}

/*! \brief Exercise local connection-slot ownership without opening sockets.
 * \return True when reservation, release and restart agree.
 */
static bool satptest_pool(void)
{
	satp_connection_state* first;
	satp_connection_state* second;
	bool res;

	res = satp_connections_initialize(2U);

	if (res == true)
	{
		first = satp_connections_next();
		second = satp_connections_next();
		res = first != NULL && second != NULL && first != second && satp_connections_full();

		if (first != NULL)
		{
			satp_connections_reset(first->cid);
		}

		if (second != NULL)
		{
			satp_connections_reset(second->cid);
		}

		res = res && satp_connections_available() == 2U;
		satp_connections_dispose();

		if (satp_connections_initialize(1U) == true)
		{
			res = res && satp_connections_available() == 1U;
			satp_connections_dispose();
		}
		else
		{
			res = false;
		}
	}

	return res ? true : satptest_failure("  SATP03-08.1: pool ownership or restart failed");
}

/*! \brief Exercise diagnostics in a disposable workspace.
 * \param path Borrowed null-terminated new log filename; must not exist.
 * \return True on successful write, read, reset and cleanup.
 */
static bool satptest_logger(const char* path)
{
	char output[1024U] = { 0 };
	size_t initial;
	bool res;

	if (qsc_fileutils_exists(path) == true)
	{
		return satptest_failure("  SATP03-09.1: refusing to overwrite an existing file");
	}

	satp_logger_initialize(path);
	initial = satp_logger_size();
	res = satp_logger_exists() && initial > 0U && satp_logger_write("SATP03 disposable diagnostic") && satp_logger_size() > initial;

	if (res == true)
	{
		satp_logger_read(output, sizeof(output) - 1U);
		res = qsc_stringutils_find_string(output, "SATP03 disposable diagnostic") >= 0;
		satp_logger_reset();
		res = res && satp_logger_size() == initial;
	}

	satp_logger_dispose();

	if (qsc_fileutils_exists(path) == true)
	{
		if (qsc_fileutils_delete(path) == false)
		{
			res = false;
		}
	}

	return res ? true : satptest_failure("  SATP03-09.2: diagnostic lifecycle failed");
}

/*! \brief Verify ordinary local API rejection before session establishment.
 * \return True when empty input and unopened channel are rejected with documented status.
 */
static bool satptest_local_status(void)
{
	uint8_t input[1U] = { 1U };
	uint8_t output[1U + SATP_MACTAG_SIZE] = { 0U };
	satp_network_packet packet = { 0 };
	satp_connection_state conn = { 0 };
	bool res;

	packet.pmessage = output;
	res = satp_encrypt_packet(&conn, input, 0U, &packet) == satp_error_invalid_input &&
		satp_encrypt_packet(&conn, input, sizeof(input), &packet) == satp_error_channel_down;
	return res ? true : satptest_failure("  SATP03-10.1: local status contract mismatch");
}

/*! \brief Check explicit diagnostic disablement and repeatable disposal.
 * \return True when disabled logging produces no file or successful write.
 */
static bool satptest_logger_disabled(void)
{
	bool res;

	satp_logger_initialize("");
	res = !satp_logger_exists() && satp_logger_size() == 0U && !satp_logger_write("SATP03 disabled diagnostic");
	satp_logger_dispose();
	satp_logger_dispose();
	return res ? true : satptest_failure("  SATP03-11.1: disabled diagnostics contract failed");
}

/*! \brief Execute all named tests in fixed sequential order.
 * \param argc Argument count.
 * \param argv Borrowed argument vector: executable, new diagnostic path, optional --interactive.
 * \return EXIT_SUCCESS if all groups pass; EXIT_FAILURE otherwise.
 */
/*! \brief Check SIMD alignment of the native listener connection pool.
 * \details AVX512 RCS embeds 64-byte-aligned vector state in each connection.
 * \return True if all inspected slots satisfy the configured QSC alignment.
 * \note Uses only disposable, inactive pool slots; not a live-session test.
 */
static bool satptest_connection_alignment(void)
{
	satp_connection_state* first;
	satp_connection_state* second;
	bool res;

	first = NULL;
	second = NULL;
	res = satp_connections_initialize(2U);

	if (res == true)
	{
		first = satp_connections_index(0U);
		second = satp_connections_index(1U);
		res = first != NULL && second != NULL &&
			((uintptr_t)first % (uintptr_t)QSC_SIMD_ALIGNMENT) == 0U &&
			((uintptr_t)second % (uintptr_t)QSC_SIMD_ALIGNMENT) == 0U &&
			((uintptr_t)second - (uintptr_t)first) == sizeof(satp_connection_state);
		satp_connections_dispose();
	}

	return res ? true : satptest_failure("  SATP03-12.1: connection pool SIMD alignment or lifecycle failure");
}

int main(int argc, char** argv)
{
	unsigned int passed;
	unsigned int failed;
	bool interactive;

	if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--interactive") != 0))
	{
		qsc_consoleutils_print_line("Usage: SATPTest <new-disposable-log-path> [--interactive]");
		return EXIT_FAILURE;
	}

	interactive = argc == 3;
	passed = 0U;
	failed = 0U;
	qsc_consoleutils_print_line("SATP native regression suite | SATP-03 | QRCS");
#if defined(SATP_USE_RCS_ENCRYPTION)
	qsc_consoleutils_print_line("Cipher profile: RCS-256");
#else
	qsc_consoleutils_print_line("Cipher profile: AES-256-GCM");
#endif
	qsc_consoleutils_print_line("Disposable local fixtures only; no production credentials.");

	if (satptest_configuration() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-01 Configuration dimensions");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-01 Configuration dimensions");
	}

	if (satptest_packet_format() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-02 Packet encoding and round trip");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-02 Packet encoding and round trip");
	}

	if (satptest_authority() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-03 Authority issuance and serialized records");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-03 Authority issuance and serialized records");
	}

	if (satptest_device_inventory() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-04 Device inventory and exhaustion");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-04 Device inventory and exhaustion");
	}

	if (satptest_validity() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-05 Credential validity metadata");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-05 Credential validity metadata");
	}

	if (satptest_passphrase() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-06 Passphrase and verifier agreement");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-06 Passphrase and verifier agreement");
	}

	if (satptest_record_roundtrip() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-07 Sequential protected records");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-07 Sequential protected records");
	}

	if (satptest_pool() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-08 Connection pool allocation and restart");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-08 Connection pool allocation and restart");
	}

	if (satptest_logger(argv[1]) == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-09 Diagnostic file lifecycle");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-09 Diagnostic file lifecycle");
	}

	if (satptest_local_status() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-10 Local invalid-input and unopened-channel status");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-10 Local invalid-input and unopened-channel status");
	}

	if (satptest_logger_disabled() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-11 Disabled diagnostic lifecycle");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-11 Disabled diagnostic lifecycle");
	}

	if (satptest_connection_alignment() == true)
	{
		++passed;
		qsc_consoleutils_print_line("[PASS] SATP03-12 Connection pool SIMD alignment");
	}
	else
	{
		++failed;
		qsc_consoleutils_print_line("[FAIL] SATP03-12 Connection pool SIMD alignment");
	}

	printf("Summary: %u passed, %u failed\n", passed, failed);

	if (interactive == true)
	{
		qsc_consoleutils_print_line("Press Enter to close.");
		(void)getchar();
	}

	return failed == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
}
