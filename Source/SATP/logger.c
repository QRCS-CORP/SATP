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

/*! \file logger.c
 * \brief Process-local synchronized diagnostic file implementation.
 */

#include "logger.h"
#include "async.h"
#include "consoleutils.h"
#include "fileutils.h"
#include "folderutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"
#if defined(QSC_SYSTEM_OS_WINDOWS)
#	include <windows.h>
#endif

static char m_log_path[QSC_SYSTEM_MAX_PATH] = { 0 }; /*!< Configured path, protected by the process-lifetime lock. */
static size_t m_log_users = 0U; /*!< Number of native sessions holding a diagnostic reference. */
static bool m_log_explicit = false; /*!< An explicit logger initialization owns the configuration. */

#if defined(QSC_SYSTEM_OS_WINDOWS)
static SRWLOCK m_log_lock = SRWLOCK_INIT; /*!< Process-lifetime exclusive logger lock. */
#else
static pthread_mutex_t m_log_lock = PTHREAD_MUTEX_INITIALIZER; /*!< Process-lifetime logger mutex. */
#endif

/*! \brief Acquire the static logger lock; no session owns its lifetime. */
static void logger_lock(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	AcquireSRWLockExclusive(&m_log_lock);
#else
	(void)pthread_mutex_lock(&m_log_lock);
#endif
}

/*! \brief Release the static logger lock. */
static void logger_unlock(void)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	ReleaseSRWLockExclusive(&m_log_lock);
#else
	(void)pthread_mutex_unlock(&m_log_lock);
#endif
}

/*! \brief Resolve the default log filename; clear it on failure.
 * \param path Writable QSC_SYSTEM_MAX_PATH-byte buffer.
 * \note Called with the logger lock held.
 */
static void logger_default_path(char* path)
{
#if defined(QSC_SYSTEM_OS_WINDOWS)
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_app_data, path);
#else
	qsc_folderutils_get_directory(qsc_folderutils_directories_user_documents, path);
#endif

	if (path[0U] != '\0' && qsc_folderutils_directory_exists(path) == true)
	{
		qsc_folderutils_append_delimiter(path);

		if (qsc_folderutils_directory_has_delimiter(path) == true &&
			qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, SATP_LOGGER_PATH) != 0U &&
			(qsc_folderutils_directory_exists(path) == true || qsc_folderutils_create_directory(path) == true))
		{
			qsc_folderutils_append_delimiter(path);

			if (qsc_folderutils_directory_has_delimiter(path) == true &&
				qsc_stringutils_concat_strings(path, QSC_SYSTEM_MAX_PATH, SATP_LOGGER_FILE) != 0U)
			{
				return;
			}
		}
	}

	qsc_memutils_clear(path, QSC_SYSTEM_MAX_PATH);
}

/*! \brief Check the configured file while holding the logger lock.
 * \return True if the configured file exists.
 */
static bool logger_exists_locked(void)
{
	return m_log_path[0U] != '\0' && qsc_fileutils_exists(m_log_path) == true;
}

/*! \brief Replace the diagnostic file with its initial header.
 * \return True on complete write; false if disabled or unavailable.
 * \note Called with the logger lock held; not a secure file-erasure operation.
 */
static bool logger_reset_locked(void)
{
	char dtm[QSC_TIMESTAMP_STRING_SIZE] = { 0 };
	char msg[sizeof(SATP_LOGGER_HEAD) + QSC_TIMESTAMP_STRING_SIZE + sizeof("\nCreated: \n")] = { 0 };
	size_t len;
	bool res;

	res = false;

	if (m_log_path[0U] != '\0')
	{
		qsc_timestamp_current_datetime(dtm);
		qsc_stringutils_copy_string(msg, sizeof(msg), SATP_LOGGER_HEAD);
		qsc_stringutils_concat_strings(msg, sizeof(msg), "\nCreated: ");
		qsc_stringutils_concat_strings(msg, sizeof(msg), dtm);
		len = qsc_stringutils_concat_strings(msg, sizeof(msg), "\n");
		res = len != 0U && qsc_fileutils_copy_stream_to_file(m_log_path, msg, len) == true;
	}

	return res;
}

/*! \brief Set a diagnostic destination while holding the logger lock.
 * \param path Borrowed filename; NULL selects the default, empty disables logging.
 */
static void logger_configure_locked(const char* path)
{
	qsc_memutils_clear(m_log_path, sizeof(m_log_path));

	if (path == NULL)
	{
		logger_default_path(m_log_path);
	}
	else if (path[0U] != '\0' && qsc_stringutils_string_size(path) < sizeof(m_log_path))
	{
		qsc_stringutils_copy_string(m_log_path, sizeof(m_log_path), path);
	}

	if (m_log_path[0U] != '\0' && logger_exists_locked() == false && logger_reset_locked() == false)
	{
		qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	}
}

/*! \brief Acquire a native session's diagnostic reference; paired with release. */
void satp_logger_acquire(void)
{
	logger_lock();

	if (m_log_users == 0U && m_log_explicit == false)
	{
		logger_configure_locked(NULL);
	}

	++m_log_users;
	logger_unlock();
}

/*! \brief Release a native session's diagnostic reference. */
void satp_logger_release(void)
{
	logger_lock();

	if (m_log_users != 0U)
	{
		--m_log_users;
	}

	if (m_log_users == 0U && m_log_explicit == false)
	{
		qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	}

	logger_unlock();
}

/*! \brief Clear the explicit diagnostic configuration without destroying synchronization. */
void satp_logger_dispose(void)
{
	logger_lock();
	m_log_explicit = false;
	qsc_memutils_clear(m_log_path, sizeof(m_log_path));
	logger_unlock();
}

/*! \brief Configure the diagnostic destination.
 * \param path Borrowed filename; NULL selects default, empty disables logging.
 */
void satp_logger_initialize(const char* path)
{
	logger_lock();
	m_log_explicit = true;
	logger_configure_locked(path);
	logger_unlock();
}

/*! \brief Check the configured log file.
 * \return True if the configured file exists.
 */
bool satp_logger_exists(void)
{
	bool res;

	logger_lock();
	res = logger_exists_locked();
	logger_unlock();

	return res;
}

/*! \brief Print the configured log; serialized with other logger operations. */
void satp_logger_print(void)
{
	char buf[SATP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 5U] = { 0 };
	FILE* fp;

	logger_lock();

	if (logger_exists_locked() == true)
	{
		fp = qsc_fileutils_open(m_log_path, qsc_fileutils_mode_read, false);

		if (fp != NULL)
		{
			while (fgets(buf, sizeof(buf), fp) != NULL)
			{
				qsc_consoleutils_print_safe(buf);
			}

			qsc_fileutils_close(fp);
		}
	}

	logger_unlock();
}

/*! \brief Read up to otplen bytes, clearing unused output.
 * \param output Writable otplen-byte buffer; NULL is ignored.
 * \param otplen Buffer capacity, in bytes; zero is ignored.
 */
void satp_logger_read(char* output, size_t otplen)
{
	if (output != NULL && otplen != 0U)
	{
		logger_lock();
		qsc_memutils_clear(output, otplen);

		if (logger_exists_locked() == true)
		{
			(void)qsc_fileutils_safe_read(m_log_path, 0U, output, otplen);
		}

		logger_unlock();
	}
}

/*! \brief Reset the configured log to its initial header. */
void satp_logger_reset(void)
{
	logger_lock();
	(void)logger_reset_locked();
	logger_unlock();
}

/*! \brief Get the current diagnostic file size.
 * \return Size in bytes, or zero when unavailable.
 */
size_t satp_logger_size(void)
{
	size_t res;

	res = 0U;
	logger_lock();

	if (logger_exists_locked() == true)
	{
		res = qsc_fileutils_get_size(m_log_path);
	}

	logger_unlock();

	return res;
}

/*! \brief Append a complete diagnostic record.
 * \param message Borrowed null-terminated nonsecret message, at most SATP_LOGGING_MESSAGE_MAX bytes.
 * \return True on successful append and close, false otherwise.
 */
bool satp_logger_write(const char* message)
{
	char buf[SATP_LOGGING_MESSAGE_MAX + QSC_TIMESTAMP_STRING_SIZE + 5U] = { 0 };
	FILE* fp;
	size_t len;
	bool res;

	res = false;

	if (message != NULL)
	{
		len = qsc_stringutils_string_size(message);

		if (len > 0U && len <= SATP_LOGGING_MESSAGE_MAX)
		{
			logger_lock();

			if (logger_exists_locked() == true)
			{
				qsc_timestamp_current_datetime(buf);
				qsc_stringutils_concat_strings(buf, sizeof(buf), " : ");
				qsc_stringutils_concat_strings(buf, sizeof(buf), message);
				len = qsc_stringutils_concat_strings(buf, sizeof(buf), "\n");
				fp = qsc_fileutils_open(m_log_path, qsc_fileutils_mode_append, true);

				if (fp != NULL)
				{
					res = len != 0U && fwrite(buf, 1U, len, fp) == len;

					if (fclose(fp) != 0)
					{
						res = false;
					}
				}
			}

			logger_unlock();
		}
	}

	return res;
}
