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

/*! \file connections.c
 * \brief Native listener-owned connection pool implementation.
 */

#include "connections.h"
#include "async.h"
#include "memutils.h"
#include "socket.h"

/** \cond */
/*! \struct satp_connection_set
 * \brief Listener-owned connection pool and slot occupancy.
 */
typedef struct satp_connection_set
{
	satp_connection_state* conset; /*!< SIMD-aligned owned array of connection slots. */
	bool* active; /*!< Owned array of slot occupancy flags. */
	size_t count; /*!< Number of allocated slots. */
} satp_connection_set; /*!< Internal pool type. */

/*! \brief Pool storage; listener owns initialization and destruction. */
static satp_connection_set m_connection_set;
/*! \brief Protects slot occupancy and final socket release. */
static qsc_mutex m_pool_mutex;
/*! \brief Lifecycle flag; access only within the listener-owned pool lifetime. */
static bool m_state_initialized;
/** \endcond */

/*! \brief Query slot occupancy under the pool lock.
 * \param index Slot index.
 * \return True if the index identifies an occupied slot.
 */
bool satp_connections_active(size_t index)
{
	bool res;

	res = false;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if (index < m_connection_set.count)
		{
			res = m_connection_set.active[index];
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

/*! \brief Count unused slots under the pool lock.
 * \return Available slot count, or zero when uninitialized.
 */
size_t satp_connections_available(void)
{
	size_t count;

	count = 0U;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				++count;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return count;
}

/*! \brief Erase inactive slots; live slots remain owned by their workers.
 */
void satp_connections_clear(void)
{
	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				qsc_memutils_secure_erase(&m_connection_set.conset[i], sizeof(satp_connection_state));
				m_connection_set.conset[i].cid = (uint32_t)i;
				m_connection_set.conset[i].target.connection = QSC_UNINITIALIZED_SOCKET;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
}

/*! \brief Release a drained pool; call only on the listener after all workers have joined.
 */
void satp_connections_dispose(void)
{
	if (m_state_initialized == true && satp_connections_available() == m_connection_set.count)
	{
		if (m_connection_set.conset != NULL)
		{
			satp_connections_clear();

			if (m_connection_set.conset != NULL)
			{
				qsc_memutils_aligned_free(m_connection_set.conset);
				m_connection_set.conset = NULL;
			}
		}

		if (m_connection_set.active != NULL)
		{
			qsc_memutils_alloc_free(m_connection_set.active);
			m_connection_set.active = NULL;
		}

		m_connection_set.count = 0U;

		if (m_pool_mutex)
		{
			(void)qsc_async_mutex_destroy(m_pool_mutex);
			m_pool_mutex = 0;
		}

		m_state_initialized = false;
	}
}

/*! \brief Look up a borrowed slot by index.
 * \param index Slot index.
 * \return Borrowed slot or NULL; caller must already own its lifetime.
 */
satp_connection_state* satp_connections_index(size_t index)
{
	satp_connection_state* res;

	res = NULL;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if (index < m_connection_set.count)
		{
			res = &m_connection_set.conset[index];
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

/*! \brief Query whether the pool has no available slot.
 * \return True when full or uninitialized.
 */
bool satp_connections_full(void)
{
	bool res;

	res = true;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				res = false;
				break;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

/*! \brief Look up a borrowed slot by identifier.
 * \param cid Slot identifier.
 * \return Borrowed slot or NULL; caller must already own its lifetime.
 */
satp_connection_state* satp_connections_get(uint32_t cid)
{
	satp_connection_state* res;

	res = NULL;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.conset[i].cid == cid)
			{
				res = &m_connection_set.conset[i];
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

/*! \brief Allocate a new listener-owned pool.
 * \details Connection slots use QSC SIMD alignment because the RCS state
 * contains architecture-specific vector members on accelerated builds.
 * \param count Nonzero number of slots within representable identifier and allocation bounds.
 * \return True on success; false leaves the pool uninitialized.
 */
bool satp_connections_initialize(size_t count)
{
	SATP_ASSERT(count != 0U);

	bool res;

	res = false;

	if (count != 0U && count <= UINT32_MAX && count <= SIZE_MAX / sizeof(satp_connection_state) &&
		count <= SIZE_MAX / sizeof(bool) && m_state_initialized == false)
	{
		m_pool_mutex = qsc_async_mutex_create();

		if (m_pool_mutex != 0)
		{
			m_connection_set.conset = (satp_connection_state*)qsc_memutils_aligned_alloc(QSC_SIMD_ALIGNMENT, count * sizeof(satp_connection_state));

			if (m_connection_set.conset != NULL)
			{
				m_connection_set.active = qsc_memutils_malloc(count * sizeof(bool));

				if (m_connection_set.active != NULL)
				{
					qsc_memutils_clear(m_connection_set.conset, count * sizeof(satp_connection_state));
					m_connection_set.count = count;

					for (size_t i = 0U; i < count; ++i)
					{
						m_connection_set.conset[i].cid = (uint32_t)i;
						m_connection_set.conset[i].target.connection = QSC_UNINITIALIZED_SOCKET;
						m_connection_set.active[i] = false;
					}

					m_state_initialized = true;
					res = true;
				}
				else
				{
					qsc_memutils_aligned_free(m_connection_set.conset);
					m_connection_set.conset = NULL;
				}
			}

			if (res == false)
			{
				(void)qsc_async_mutex_destroy(m_pool_mutex);
				m_pool_mutex = 0;
			}
		}
	}

	return res;
}

/*! \brief Reserve an unused slot for one owner.
 * \return Borrowed reserved slot or NULL; owner must release it.
 */
satp_connection_state* satp_connections_next(void)
{
	satp_connection_state* res;

	res = NULL;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == false)
			{
				res = &m_connection_set.conset[i];
				m_connection_set.active[i] = true;
				break;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}

/*! \brief Release an exclusively owned slot after socket closure.
 * \param cid Slot identifier; no concurrent owner may access it.
 */
void satp_connections_reset(uint32_t cid)
{
	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.conset[i].cid == cid)
			{
				qsc_memutils_secure_erase(&m_connection_set.conset[i], sizeof(satp_connection_state));
				m_connection_set.conset[i].cid = (uint32_t)i;
				m_connection_set.conset[i].target.connection = QSC_UNINITIALIZED_SOCKET;
				m_connection_set.active[i] = false;
				break;
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
}

/*! \brief Signals active receiver sockets while holding the pool ownership lock.
 * \warning The receiver remains responsible for final closure and slot release.
 * \note Does not perform blocking receives or invoke application callbacks.
 */
void satp_connections_shutdown_active(void)
{
	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		for (size_t i = 0U; i < m_connection_set.count; ++i)
		{
			if (m_connection_set.active[i] == true &&
				m_connection_set.conset[i].target.connection != QSC_UNINITIALIZED_SOCKET)
			{
				(void)qsc_socket_shut_down(&m_connection_set.conset[i].target, qsc_socket_shut_down_flag_both);
			}
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
}

/*! \brief Closes the receiver-owned native socket and releases its pool slot atomically.
 * \param cid: [uint32_t] Pool slot identifier saved before KEX or state disposal.
 * \warning Only the terminating worker or an owner of an unstarted worker may call this.
 */
void satp_connections_close_reset(uint32_t cid)
{
	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);

		if ((size_t)cid < m_connection_set.count && m_connection_set.active[cid] == true)
		{
			(void)qsc_socket_close_socket(&m_connection_set.conset[cid].target);
			qsc_memutils_secure_erase(&m_connection_set.conset[cid], sizeof(satp_connection_state));
			m_connection_set.conset[cid].cid = cid;
			m_connection_set.conset[cid].target.connection = QSC_UNINITIALIZED_SOCKET;
			m_connection_set.active[cid] = false;
		}

		qsc_async_mutex_unlock(m_pool_mutex);
	}
}

/*! \brief Query allocated pool capacity.
 * \return Number of slots, or zero if uninitialized.
 */
size_t satp_connections_size(void)
{
	size_t res;

	res = 0U;

	if (m_state_initialized == true)
	{
		qsc_async_mutex_lock(m_pool_mutex);
		res = m_connection_set.count;
		qsc_async_mutex_unlock(m_pool_mutex);
	}

	return res;
}
