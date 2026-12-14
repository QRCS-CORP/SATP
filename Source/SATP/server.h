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

/*! \def SATP_SERVER_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_SERVER_H
#define SATP_SERVER_H

#include "satp.h"
#include "rcs.h"
#include "socketserver.h"

/**
 * \file server.h
 * \brief SATP Server functions.
 *
 * \details
 * This header declares the functions used to implement the server component of the Symmetric Authenticated Tunneling Protocol (SATP).
 * The server functions manage client connections, application authentication, and control the server lifecycle through operations
 * such as pausing, resuming, and quitting. SATP employs a multi-threaded server design that supports both IPv4 and IPv6 connections.
 *
 * The functions provided in this header include:
 * - Pausing the server to suspend acceptance of new connections.
 * - Quitting the server by closing all active connections.
 * - Resuming the server listener from a paused state.
 * - Starting the multi-threaded server on IPv4 and IPv6 interfaces with support for callback functions to process
 *   incoming data and handle disconnect events.
 *
 * \note SATP_EXPORT_API is used to ensure proper symbol visibility.
 */

/*!
 * \def SATP_SERVER_PAUSE_INTERVAL
 * \brief The pause interval used by the server pause function.
 *
 * This macro defines the time interval (in milliseconds) that the server will pause before resuming
 * operations or processing new connection requests.
 */
#define SATP_SERVER_PAUSE_INTERVAL 100

/*! \brief Generate printable passphrase bytes.
 * \param passphrase Writable length-byte output, erased on failure; no terminator appended.
 * \param length Nonzero requested byte count.
 */
SATP_EXPORT_API void satp_server_passphrase_generate(char* passphrase, size_t length);

/*! \brief Derive the native SCB verifier.
 * \param phash Writable SATP_HASH_SIZE-byte output, erased on failure; may exactly alias passphrase.
 * \param passphrase Readable passlen-byte passphrase.
 * \param passlen Must equal a QSC SCB seed size (32 or 64 bytes); native authentication uses 32.
 */
SATP_EXPORT_API void satp_server_passphrase_hash_generate(uint8_t* phash, const char* passphrase, size_t passlen);

/*! \brief Verify the native SCB verifier.
 * \param phash Readable SATP_HASH_SIZE-byte stored verifier.
 * \param passphrase Readable passlen-byte passphrase.
 * \param passlen Must equal a QSC SCB seed size (32 or 64 bytes); native authentication uses 32.
 * \return True only on successful derivation and match.
 */
SATP_EXPORT_API bool satp_server_passphrase_hash_verify(const uint8_t* phash, const char* passphrase, size_t passlen);

/**
 * \brief Pause the server.
 *
 * \details
 * This function temporarily suspends the acceptance of new client connections. While paused, the server continues
 * to service existing connections but does not allow any new joins until it is resumed.
 */
SATP_EXPORT_API void satp_server_pause(void);

/**
 * \brief Quit the server.
 *
 * \details
 * Requests termination of the active listener. The listener signals sockets, joins workers and releases resources before its blocking start call returns. This function is nonblocking; callers must allow application callbacks to return.
 */
SATP_EXPORT_API void satp_server_quit(void);

/**
 * \brief Resume the server listener.
 *
 * \details
 * This function resumes the server's listener functionality after it has been paused. Once resumed, the server will
 * once again accept new incoming client connections.
 */
SATP_EXPORT_API void satp_server_resume(void);

/**
 * \brief Start the IPv4 multi-threaded server.
 *
 * \details
 * This function initializes and starts the SATP server for IPv4 connections using a multi-threaded architecture.
 * It listens on the provided socket and uses the specified SATP private key for secure key exchange and authentication.
 * Three callback functions are provided:
 * - A receive callback to process incoming client data streams.
 * - A disconnect callback to notify the application when a client disconnects.
 * - An authentication callback to decide whether the protected session is admitted.
 *
 * \note One listener per process; do not overlap a native client call until shared diagnostics are qualified. Call control functions after startup. Callbacks must return cooperatively and must not close, dispose or retain borrowed connection state.
 * \param skey [const] Borrowed server derivation credential; keep valid until the blocking server call returns.
 * \param receive_callback Callback processing borrowed authenticated bytes and connection state during invocation.
 * \param disconnect_callback Optional callback receiving a borrowed connection during disconnect notification.
 * \param authentication_callback Required admission callback receiving borrowed connection and exactly SATP_DID_SIZE identity bytes plus SATP_HASH_SIZE passphrase bytes; native identity scope is checked before invocation.
 *
 * \return SATP status; concurrent start returns satp_error_invalid_request.
 */
SATP_EXPORT_API satp_errors satp_server_start_ipv4(const satp_server_key* skey,
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(satp_connection_state*),
	bool (*authentication_callback)(satp_connection_state*, const uint8_t*, size_t));

/**
 * \brief Start the IPv6 multi-threaded server.
 *
 * \details
 * This function initializes and starts the SATP server for IPv6 connections using a multi-threaded design.
 * It listens on the provided IPv6 socket and employs the specified SATP private key for secure communications.
 * The server uses receive, disconnect and application authentication callbacks.
 *
 * \note One listener per process; do not overlap a native client call until shared diagnostics are qualified. Call control functions after startup. Callbacks must return cooperatively and must not close, dispose or retain borrowed connection state.
 * \param skey [const] Borrowed server derivation credential; keep valid until the blocking server call returns.
 * \param receive_callback Callback processing borrowed authenticated bytes and connection state during invocation.
 * \param disconnect_callback Optional callback receiving a borrowed connection during disconnect notification.
 * \param authentication_callback Required admission callback receiving borrowed connection and exactly SATP_DID_SIZE identity bytes plus SATP_HASH_SIZE passphrase bytes; native identity scope is checked before invocation.
 *
 * \return SATP status; concurrent start returns satp_error_invalid_request.
 */
SATP_EXPORT_API satp_errors satp_server_start_ipv6(const satp_server_key* skey,
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t),
	void (*disconnect_callback)(satp_connection_state*),
	bool (*authentication_callback)(satp_connection_state*, const uint8_t*, size_t));

#endif
