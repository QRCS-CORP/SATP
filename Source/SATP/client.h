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

/*! \def SATP_CLIENT_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_CLIENT_H
#define SATP_CLIENT_H

#include "satpcommon.h"
#include "satp.h"
#include "socketclient.h"

/*!
 * \file client.h
 * \brief SATP client connection and protected communication interfaces.
 * \details The client establishes a symmetric channel, performs application authentication,
 * and invokes the sender and receiver callbacks. Connections are owned by the native client
 * for the lifetime of the blocking connect call. Callback pointers and receive buffers are borrowed.
 * Persistent device credential consumption is a caller responsibility in this native interface.
 */

/*!
 * \brief Send an error code to the remote host.
 *
 * \details
 * This function transmits an SATP error code over the specified socket, thereby informing the remote host
 * of an error condition encountered during communication.
 *
 * \param sock A pointer to the initialized socket structure.
 * \param error The SATP error code to be sent.
 */
SATP_EXPORT_API void satp_client_send_error(const qsc_socket* sock, satp_errors error);

/*!
 * \brief Establish an IPv4 connection and perform the SATP key exchange.
 *
 * \details
 * The blocking call establishes the channel and application authentication, runs the sender and receive worker,
 * and releases the connection before returning.
 *
 * \note Native client calls must be serialized within a process and must not overlap a native listener until concurrent sessions are qualified. Sender callbacks must return cooperatively.
 * \param ckey Borrowed initialized device credential, including a readable SATP_HASH_SIZE-byte passphrase (spass), not a precomputed verifier.
 * \param address A pointer to the server's IPv4 network address.
 * \param port The server's port number.
 * \param send_func Required sender callback; exclusively owns transmit operations during invocation. Return to request closure; do not close, dispose or retain the borrowed connection.
 * \param receive_callback Required receive callback; borrows authenticated data and connection for invocation only. Must not transmit, close, dispose or retain the connection.
 *
 * \return Returns a value of type \c satp_errors indicating the success or failure of the connection
 *         and key exchange process.
 */
SATP_EXPORT_API satp_errors satp_client_connect_ipv4(satp_device_key* ckey,
	const qsc_ipinfo_ipv4_address* address, uint16_t port,
	void (*send_func)(satp_connection_state*),
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t));

/*!
 * \brief Establish an IPv6 connection and perform the SATP key exchange.
 *
 * \details
 * The blocking IPv6 call establishes the channel and application authentication, runs the sender and receive worker,
 * and releases the connection before returning.
 *
 * \note Native client calls must be serialized within a process and must not overlap a native listener until concurrent sessions are qualified. Sender callbacks must return cooperatively.
 * \param ckey Borrowed initialized device credential, including a readable SATP_HASH_SIZE-byte passphrase (spass), not a precomputed verifier.
 * \param address A pointer to the server's IPv6 network address.
 * \param port The server's port number.
 * \param send_func Required sender callback; exclusively owns transmit operations during invocation. Return to request closure; do not close, dispose or retain the borrowed connection.
 * \param receive_callback Required receive callback; borrows authenticated data and connection for invocation only. Must not transmit, close, dispose or retain the connection.
 *
 * \return Returns a value of type \c satp_errors indicating the success or failure of the connection
 *         and key exchange process.
 */
SATP_EXPORT_API satp_errors satp_client_connect_ipv6(satp_device_key* ckey,
	const qsc_ipinfo_ipv6_address* address, uint16_t port,
	void (*send_func)(satp_connection_state*),
	void (*receive_callback)(satp_connection_state*, const uint8_t*, size_t));

/*!
 * \brief Close the remote session and dispose of client resources.
 *
 * \details
 * This function closes the SATP client session by sending an error notification (if necessary) to the remote host,
 * and then disposing of the client state and releasing the associated socket resources.
 *
 * \param cns Exclusively owned connection state. Do not invoke while a worker can still access it.
 * \param error The SATP error code indicating the reason for closing the session.
 */
SATP_EXPORT_API void satp_client_connection_close(satp_connection_state* cns, satp_errors error);

#endif
