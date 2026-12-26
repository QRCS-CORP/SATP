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

/*! \file live_profile.c
 * \brief Linux campaign-only child profile and leak-check integration.
 * \details Link only into the instrumented SATPLivePA target. The existing
 * live test uses _exit after cooperative native shutdown. Preserve that
 * behavior while explicitly collecting the child process evidence.
 */
#include <limits.h>
#include <sanitizer/lsan_interface.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

/*! \brief LLVM instrumentation runtime: reset counters inherited from the parent. */
extern void __llvm_profile_reset_counters(void);

/*! \brief LLVM instrumentation runtime: configure the child profile filename.
 * \param name Stable, null-terminated output path retained until process exit.
 */
extern void __llvm_profile_set_filename(const char* name);

/*! \brief LLVM instrumentation runtime: write the current process profile.
 * \return Zero on success, nonzero on output failure.
 */
extern int __llvm_profile_write_file(void);

/*! \brief Call the native POSIX fork without interception.
 * \return Child PID in the parent, zero in the child, or -1 on error.
 */
extern pid_t __real_fork(void);

/*! \brief Terminate the current process without running inherited exit handlers.
 * \param status Process exit status.
 */
extern void __real__exit(int status) __attribute__((noreturn));

/*! \brief Stable child-only profile output path. */
static char m_profile_path[PATH_MAX];

/*! \brief Fork and isolate the child instrumentation counters and output.
 * \return Native fork result; child exits unsuccessfully if setup fails.
 * \details The live harness forks before starting its native worker threads.
 */
pid_t __wrap_fork(void)
{
	const char* directory;
	pid_t pid;
	int len;

	pid = __real_fork();

	if (pid == 0)
	{
		directory = getenv("SATP_PA_PROFILE_DIR");

		if (directory == NULL || directory[0U] == '\0')
		{
			(void)fprintf(stderr, "SATP child profile directory missing\n");
			__real__exit(1);
		}

		len = snprintf(m_profile_path, sizeof(m_profile_path), "%s/live-child-%ld.profraw", directory, (long)getpid());

		if (len < 0 || (size_t)len >= sizeof(m_profile_path))
		{
			(void)fprintf(stderr, "SATP child profile path invalid\n");
			__real__exit(1);
		}

		__llvm_profile_reset_counters();
		__llvm_profile_set_filename(m_profile_path);
	}

	return pid;
}

/*! \brief Save child evidence before the existing immediate termination.
 * \param status Original live-test exit status; never converts failure to success.
 * \details Native worker threads have been joined on the normal test exit path.
 * The recoverable leak check runs in the child since _exit skips exit handlers.
 */
__attribute__((noreturn)) void __wrap__exit(int status)
{
	if (m_profile_path[0U] != '\0')
	{
		if (__llvm_profile_write_file() != 0)
		{
			(void)fprintf(stderr, "SATP child profile write failed\n");
			status = 1;
		}

		if (status == 0 && __lsan_do_recoverable_leak_check() != 0)
		{
			(void)fprintf(stderr, "SATP child leak check failed\n");
			status = 1;
		}
	}

	__real__exit(status);
}
