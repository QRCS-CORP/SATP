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

/*! \def SATP_LOGGER_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_LOGGER_H
#define SATP_LOGGER_H

#include "satpcommon.h"

/**
 * \file logger.h
 * \brief SATP logging functions.
 *
 * \details
 * This header file defines the internal logging functions for the Symmetric Authenticated Tunneling Protocol (SATP).
 * The logging subsystem provides basic functionality to create, manage, and inspect log files. These functions
 * allow the SATP system to record operational events, errors, and other informational messages which can be used
 * for debugging and monitoring purposes.
 *
 * The following constants are defined:
 *
 * - \c SATP_LOGGING_MESSAGE_MAX: Maximum length allowed for a single log message.
 * - \c SATP_LOGGER_PATH: The default directory path for SATP log files.
 * - \c SATP_LOGGER_FILE: The default filename for the SATP log.
 * - \c SATP_LOGGER_HEAD: The header string for the log file, which typically includes version information.
 *
 * \note These functions and constants are internal and non-exportable.
 */

/**
 * \def SATP_LOGGING_MESSAGE_MAX
 * \brief Maximum length of a log message.
 *
 * This macro defines the maximum number of characters that a single log message may contain.
 */
#define SATP_LOGGING_MESSAGE_MAX 256U

/**
 * \var SATP_LOGGER_PATH
 * \brief Default directory path for SATP log files.
 *
 * This static constant defines the default directory where the SATP log file is stored.
 */
static const char SATP_LOGGER_PATH[] = "SATP";

/**
 * \var SATP_LOGGER_FILE
 * \brief Default log file name.
 *
 * This static constant defines the default name of the SATP log file.
 */
static const char SATP_LOGGER_FILE[] = "satp.log";

/**
 * \var SATP_LOGGER_HEAD
 * \brief Default log file header.
 *
 * This static constant contains the header information written to the log file, typically including version information.
 */
static const char SATP_LOGGER_HEAD[] = "SATP Version 1.1a";

/*! \brief Acquire a diagnostic reference for a native session.
 * \note Pair each acquisition with a release; operations are serialized within the process.
 */
void satp_logger_acquire(void);

/*! \brief Release a native diagnostic reference after worker completion. */
void satp_logger_release(void);

/*! \brief Clear the explicit configuration and disable logging until reconfigured.
 * \note Safe to repeat. Does not destroy the process-lifetime lock or native references.
 */
void satp_logger_dispose(void);

/**
 * \brief Check if the SATP log file exists.
 *
 * \details
 * This function checks for the existence of the SATP log file in the configured logging directory.
 *
 * \return Returns true if the log file exists; otherwise, false.
 */
bool satp_logger_exists(void);

/**
 * \brief Initialize the SATP logger.
 *
 * \details
 * This function initializes the logging subsystem by setting the log file path and creating the log file if it does not
 * already exist. The default header (\c SATP_LOGGER_HEAD) is written to the log file upon initialization.
 *
 * \param path Borrowed null-terminated filename; NULL selects the default, empty disables logging.
 * \note Reinitialization replaces the configuration atomically within this process. Unavailable destinations disable logging; no fallback for an explicit filename.
 */
void satp_logger_initialize(const char* path);

/**
 * \brief Print the contents of the SATP log file.
 *
 * \details
 * This function outputs the entire contents of the SATP log file to the standard output or designated debug stream.
 * It is useful for real-time monitoring and debugging purposes.
 */
void satp_logger_print(void);

/**
 * \brief Read the SATP log file into a provided buffer.
 *
 * \details
 * This function reads the content of the SATP log file and copies it into the specified output buffer.
 * The caller provides \c otplen bytes. Unused bytes are cleared; a full buffer is not necessarily null-terminated.
 *
 * \param output A pointer to the buffer where the log content will be stored.
 * \param otplen The size, in bytes, of the output buffer.
 */
void satp_logger_read(char* output, size_t otplen);

/**
 * \brief Reset the SATP log.
 *
 * \details
 * This function replaces the SATP log file with its initial header. It does not securely erase historical disk contents.
 * This operation is useful for clearing old log data before starting a new session.
 */
void satp_logger_reset(void);

/**
 * \brief Get the current size of the SATP log file.
 *
 * \details
 * This function returns the size of the log file in bytes. It can be used to monitor log growth and manage log rotation.
 *
 * \return The size of the log file in bytes.
 */
size_t satp_logger_size(void);

/**
 * \brief Write a message to the SATP log file.
 *
 * \details
 * This function writes the specified log message to the SATP log file. The message should be a null-terminated string,
 * and its length must be between 1 and \c SATP_LOGGING_MESSAGE_MAX bytes. Do not supply secrets.
 *
 * \param message [const] The log message to be written.
 *
 * \return Returns true if the message was successfully written to the log file; otherwise, false.
 */
bool satp_logger_write(const char* message);

/*! \brief Legacy declaration for a manual logger test.
 * \return Intended to return true on success.
 * \warning No definition is present in this native source snapshot. Do not call
 * this declaration until the separate regression test project provides a supported test entry point.
 */
bool satp_logger_test(void);

#endif
