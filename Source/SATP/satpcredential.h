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

/*! \file satpcredential.h
 * \brief Internal native credential and authentication contracts.
 * \details These declarations are shared by the native library and its reference applications;
 * they are not the commercial SDK or its stable ABI.
 */
/*! \def SATP_CREDENTIAL_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_CREDENTIAL_H
#define SATP_CREDENTIAL_H

#include "kex.h"

/*! \brief Check an exclusive UTC credential expiration boundary.
 * \param expiration Absolute Unix epoch seconds; zero is invalid.
 * \return True only when the clock is available and strictly before expiration.
 */
bool satp_credential_expiration_valid(uint64_t expiration);

/*! \brief Issue a device credential within the parent server scope.
 * \param dkey Writable exclusively owned device key; erased on rejection, with spass set to NULL.
 * \param skey Borrowed, valid server credential.
 * \param did Readable SATP_DID_SIZE-byte identity with matching server prefix.
 * \return True on successful issuance; false on invalid input, scope or expiration.
 * \note Input and output must not overlap. Does not reserve identity uniqueness or persist state.
 */
bool satp_generate_device_key_checked(satp_device_key* dkey, const satp_server_key* skey, const uint8_t* did);

/*! \brief Generate an exact-length printable passphrase without a terminator.
 * \param passphrase Writable length-byte output buffer.
 * \param length Requested number of bytes, greater than zero.
 * \return True on success; false on invalid input or entropy failure, with output erased on failure.
 */
bool satp_server_passphrase_generate_checked(char* passphrase, size_t length);

/*! \brief Derive the native fixed-width SCB verifier from an accepted seed.
 * \param phash Writable SATP_HASH_SIZE-byte output; may exactly alias passphrase.
 * \param passphrase Readable passlen-byte passphrase (not a C string requirement).
 * \param passlen Must equal a QSC SCB seed size (32 or 64 bytes); native authentication uses 32.
 * \return True on successful derivation; false on rejection or derivation failure, output erased.
 */
bool satp_server_passphrase_hash_generate_checked(uint8_t* phash, const char* passphrase, size_t passlen);

/*! \brief Establish the server channel and return its candidate device identity for admission.
 * \param svs Exclusively owned initialized exchange state; reset by the exchange.
 * \param cns Exclusively owned initialized connection.
 * \param did Writable SATP_DID_SIZE-byte buffer; cleared on unsuccessful exchange.
 * \return Native exchange status; successful exchange alone does not grant application authorization.
 * \note The identity must subsequently match authenticated application data before admission.
 */
satp_errors satp_kex_server_key_exchange_bound(satp_kex_server_state* svs, satp_connection_state* cns, uint8_t* did);

#endif
