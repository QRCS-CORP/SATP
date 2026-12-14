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

/*! \file doxymain.h
 * \brief Source-aligned SATP protocol overview.
 */

/*! \def SATP_DOXYMAIN_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_DOXYMAIN_H
#define SATP_DOXYMAIN_H

/*!
 * \mainpage Symmetric Authenticated Tunneling Protocol (SATP)
 *
 * \section introduction Introduction
 * SATP establishes authenticated encrypted channels between provisioned endpoints using symmetric primitives.
 * A master authority issues scoped branch/server derivation keys; a device credential contains an indexed
 * inventory of session keys. Issuance enforces the parent identity scope and inherits its exclusive UTC
 * expiration boundary. Local credentials must be unexpired at session establishment. Existing sessions
 * are not automatically terminated when the credential expires. The authority and branch credentials
 * require separate protected custody.
 *
 * \section handshake Session establishment
 * The client sends its current key identity and a random session token. The server derives the corresponding
 * device key from its branch credential. Both parties use cSHAKE256 to derive directional session material.
 * The server sends an encrypted session confirmation, which the client verifies before application authentication.
 * The supplied client and server then exchange protected application authentication data; the server's callback
 * controls admission of ordinary application messages after the native identity and record checks.
 * The native authentication record uses a fixed-width passphrase, not a precomputed verifier. SCB is
 * available for deriving and checking stored verifiers; admission remains an application policy decision.
 *
 * \section profiles Cipher profiles
 * RCS-256 is the default profile. An alternate AES-256-GCM compile-time profile is provided for qualification.
 * Record headers are associated data, binding the flags, length, sequence number and timestamp to each record.
 * Both endpoints must select the same profile. Profile support and interoperability require executed qualification.
 *
 * \section native_scope Native integration scope
 * The public native interfaces retain their fixed-size record contracts. Callers must provide complete
 * readable inputs and sufficient writable storage. Packet buffers and callback arguments are borrowed;
 * callback consumers must follow the ownership and lifetime requirements of client.h and server.h.
 * The server supports one native listener per process. Its start call blocks until listener and worker
 * cleanup; shutdown is cooperative. The client connect call owns its workers and connection until return.
 * Independent concurrent sessions are not yet qualified. Diagnostics can be disabled by an explicit
 * empty logger path and do not constitute an authentication or audit service.
 * The demonstration applications use ordinary files and are not production credential stores.
 * Neither the documented cipher profiles nor this source overview substitute for executed interoperability
 * evidence, a standalone normative specification, or a formal security analysis.
 *
 * \section custody Credential lifecycle and security assumptions
 * The device inventory is intended for single-use consumption; the proof-of-concept client advances its serialized
 * credential before connection. Production deployments need authoritative state, protected persistence, and a
 * defined recovery and renewal policy. Historical confidentiality depends on the actual compromise scope, retained
 * derivation material, backups and secure erasure. The hierarchy does not imply unconditional forward secrecy.
 * The native implementation does not itself establish independent security certification or MISRA compliance.
 *
 * \section applications Applications
 * SATP is intended for controlled communications environments, including industrial infrastructure, provisioned
 * devices and private service communications. Its proof-of-concept applications illustrate the native workflow;
 * production deployment and redistribution require an appropriate QRCS license and qualified integration.
 *
 * \section license_sec License
 * QRCS Public Research and Evaluation License (QRCS-PREL), 2025-2026. See the applicable license terms.
 *
 * \author John G. Underhill
 */

#endif
