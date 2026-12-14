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

/*! \def SATP_CIPHER_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_CIPHER_H
#define SATP_CIPHER_H

#include "satp.h"

/*! \file satpcipher.h
 * \brief Internal directional cipher integration for SATP records.
 */
#if !defined(SATP_USE_RCS_ENCRYPTION)
/*! \brief Initialize exclusively owned AES-GCM directional material.
 * \param state Output directional state.
 * \param params Key parameters with SATP_SKEY_SIZE key and SATP_NONCE_SIZE nonce bytes.
 * \param encrypt True for transmit; false for receive.
 */
void satp_cipher_initialize(satp_cipher_state* state, const satp_cipher_keyparams* params, bool encrypt);

/*! \brief Erase directional key and nonce material.
 * \param state Owned directional state, or NULL.
 */
void satp_cipher_dispose(satp_cipher_state* state);
#endif

/*! \brief Transform one record using the selected directional cipher.
 * \param state Initialized, exclusively owned directional state.
 * \param output Caller-owned output sized for plaintext or ciphertext and tag.
 * \param input Complete input sized for plaintext or ciphertext and tag.
 * \param length Plaintext length, excluding the tag.
 * \param header Serialized SATP_HEADER_SIZE-byte record header.
 * \return True on successful transformation; false on invalid input or authentication failure.
 * \warning Callers must not expose decrypted output until successful return. Serialize calls on each directional state.
 * The caller must treat a failed cipher transformation as terminal for the session; no state rollback is promised.
 */
bool satp_cipher_record_transform(satp_cipher_state* state, uint8_t* output, const uint8_t* input, size_t length, const uint8_t* header);

#endif
