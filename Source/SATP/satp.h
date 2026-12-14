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

/*! \def SATP_H
 * \brief Header inclusion guard.
 */
#ifndef SATP_H
#define SATP_H

#include "satpcommon.h"
#include "logger.h"
#include "sha3.h"
#include "socket.h"
#include "socketclient.h"

/**
* \file satp.h
* \brief SATP support header
* Common defined parameters and functions of the SATP client and server implementations.
*/

/*!
 * \def SATP_USE_RCS_ENCRYPTION
 * \brief Select the default authenticated RCS-256 profile. Define
 * SATP_USE_AES_GCM_ENCRYPTION instead for the AES-256-GCM profile.
 */
/*! \def SATP_USE_AES_GCM_ENCRYPTION
 * \brief Select the alternate AES-256-GCM profile at compile time.
 * All SATP translation units and consumers must select the same profile.
 */
#if !defined(SATP_USE_AES_GCM_ENCRYPTION) && !defined(SATP_USE_RCS_ENCRYPTION)
#	define SATP_USE_RCS_ENCRYPTION
#endif
#if defined(SATP_USE_AES_GCM_ENCRYPTION) && defined(SATP_USE_RCS_ENCRYPTION)
#	error Select exactly one SATP cipher profile.
#endif

#if defined(SATP_USE_RCS_ENCRYPTION)
#	include "rcs.h"
/*! \def satp_cipher_state \brief Native RCS directional state type. */
#	define satp_cipher_state qsc_rcs_state
/*! \def satp_cipher_dispose \brief Dispose a native RCS directional state. */
#	define satp_cipher_dispose qsc_rcs_dispose
/*! \def satp_cipher_initialize \brief Initialize a native RCS directional state. */
#	define satp_cipher_initialize qsc_rcs_initialize
/*! \def satp_cipher_keyparams \brief Native RCS key parameter type. */
#	define satp_cipher_keyparams qsc_rcs_keyparams
/*! \def satp_cipher_set_associated \brief Set RCS associated data. */
#	define satp_cipher_set_associated qsc_rcs_set_associated
/*! \def satp_cipher_transform \brief Transform an authenticated RCS record. */
#	define satp_cipher_transform qsc_rcs_transform
#else
#	include "aes.h"
/*! \def satp_cipher_keyparams \brief Native AES key parameter type. */
#	define satp_cipher_keyparams qsc_aes_keyparams
#endif

/*!
 * \details SATP (Symmetric Authenticated Tunneling Protocol) uses a
 * provisioned symmetric hierarchy. The client sends its key identity and
 * a random session token; both peers derive independent directional keys.
 * The server returns an authenticated encrypted session confirmation.
 * The native client/server applications then perform protected application
 * authentication before ordinary application traffic is admitted.
 * Historical confidentiality depends on credential custody, consumption,
 * erasure and the scope of compromise. No unconditional forward-secrecy
 * guarantee is asserted by this header.
 */

/*!
* \def SATP_CLIENT_PASSWORD_MAX
* \brief The client passphrase maximum string length
*/
#define SATP_CLIENT_PASSWORD_MAX 256U

/*!
* \def SATP_CLIENT_USERNAME_MAX
* \brief The client username maximum string length
*/
#define SATP_CLIENT_USERNAME_MAX 256U

/*!
* \def SATP_CONNECTIONS_INIT
* \brief The initial SATP connections queue size
*/
#define SATP_CONNECTIONS_INIT 1000U

/*!
* \def SATP_CONNECTIONS_MAX
* \brief Configured connection-pool ceiling; not a measured capacity guarantee.
*/
#define SATP_CONNECTIONS_MAX 50000U

/*!
 * \def SATP_CONFIG_SIZE
 * \brief The size of the protocol configuration string.
 */
#define SATP_CONFIG_SIZE 25U

/*!
 * \def SATP_ERROR_SIZE
 * \brief The size of a system error message.
 */
#define SATP_ERROR_SIZE 1U

/*!
 * \def SATP_EXPIRATION_SIZE
 * \brief The size (in bytes) of the expiration field.
 */
#define SATP_EXPIRATION_SIZE 8U

/*!
 * \def SATP_HASH_SIZE
 * \brief The SATP hash size in bytes.
 */
#define SATP_HASH_SIZE 32U

/*!
 * \def SATP_HEADER_SIZE
 * \brief The SATP packet header size in bytes.
 */
#define SATP_HEADER_SIZE 21U

/*!
 * \def SATP_KEEPALIVE_MESSAGE
 * \brief The size (in bytes) of the keep alive integer message.
 */
#define SATP_KEEPALIVE_MESSAGE 8U

/*!
 * \def SATP_KEEPALIVE_STRING
 * \brief The keep alive string size in bytes.
 */
#define SATP_KEEPALIVE_STRING 20U

/*!
 * \def SATP_KEEPALIVE_TIMEOUT
 * \brief The keep alive timeout in milliseconds (5 minutes).
 */
#define SATP_KEEPALIVE_TIMEOUT (300U * 1000U)

/*!
 * \def SATP_KEY_TREE_COUNT
 * \brief The SATP key tree count.
 */
#define SATP_KEY_TREE_COUNT 1024

/*!
 * \def SATP_MACTAG_SIZE
 * \brief Authentication tag size in bytes for the selected cipher profile.
 */
#if defined(SATP_USE_RCS_ENCRYPTION)
#	define SATP_MACTAG_SIZE 32U
#else
#	define SATP_MACTAG_SIZE 16U
#endif

/*!
 * \def SATP_MESSAGE_SIZE
 * \brief Nominal session message size in bytes; see SATP_MESSAGE_MAX for the existing encoded-body limit.
 */
#define SATP_MESSAGE_SIZE 0x10000UL

/*!
 * \def SATP_MESSAGE_MAX
 * \brief Existing maximum encoded packet body size, including authentication tag but excluding the header.
 */
#define SATP_MESSAGE_MAX (SATP_MESSAGE_SIZE + SATP_HEADER_SIZE)

/*! \def SATP_PLAINTEXT_MAX
 * \brief Largest non-empty encrypted message supported by the existing body limit.
 */
#define SATP_PLAINTEXT_MAX (SATP_MESSAGE_MAX - SATP_MACTAG_SIZE)

/*!
* \def SATP_CONNECTION_MTU
* \brief The SATP packet buffer size
*/
#define SATP_CONNECTION_MTU 1500U

/*!
 * \def SATP_NONCE_SIZE
 * \brief The nonce size in bytes
 */
#if defined(SATP_USE_RCS_ENCRYPTION)
#	define SATP_NONCE_SIZE 32U
#else
#	define SATP_NONCE_SIZE 16U
#endif

/*!
 * \def SATP_SALT_SIZE
 * \brief The SATP salt size in bytes.
 */
#define SATP_SALT_SIZE 32U

/*!
 * \def SATP_SCB_CPU_COST
 * \brief The SCB passphrase KDF CPU Cost factor.
 * 
 * \details Adjust this parameter according to your hardware and security needs.
 * Benchmark to ensure ~200 ms per hash on the server CPU.
 * Changing this parameter effects the number of total iterations the hash function
 * and memory expansion function undergoes.
 * Recommended no more than 4 on most server security profiles.
 */
#define SATP_SCB_CPU_COST 1U

/*!
 * \def SATP_SCB_MEMORY_COST
 * \brief The SCB passphrase KDF Memory Cost factor.
 * 
 * \details Adjust this parameter according to your hardware and security needs.
 * Benchmark to ensure ~200 ms per hash on the server CPU.
 * Recommended no more than 8 on most server security profiles.
 * This parameter is a memory multiplier and effects the amount of memory 
 * allocated by the SCB hashing function
 */
#define SATP_SCB_MEMORY_COST 1U

/*!
 * \def SATP_SERVER_PORT
 * \brief The default SATP server port number.
 */
#define SATP_SERVER_PORT 2701U

/*!
 * \def SATP_SEQUENCE_TERMINATOR
 * \brief The sequence number of a packet that closes a connection.
 */
#define SATP_SEQUENCE_TERMINATOR 0xFFFFFFFFUL

/*!
 * \brief Compile-time protocol profile identifier; not an independent security-strength certification.
 */
extern const char SATP_CONFIG_STRING[SATP_CONFIG_SIZE + 1U];

/* Exchange thresholds */

/*!
 * \def SATP_KEY_DURATION_DAYS
 * \brief The number of days a key remains valid.
 */
#define SATP_KEY_DURATION_DAYS 365U

/*!
 * \def SATP_PACKET_TIME_THRESHOLD
 * \brief The maximum number of seconds a packet is considered valid.
 *
 * \details
 * On networks with a shared (NTP) time source, this may be set to as low as 1 second.
 * On exterior networks, it should be adjusted (typically between 30 and 100 seconds) to account for clock differences.
 */
#define SATP_PACKET_TIME_THRESHOLD 60U

/*!
 * \def SATP_KEY_DURATION_SECONDS
 * \brief The number of seconds a key remains valid.
 */
#define SATP_KEY_DURATION_SECONDS (SATP_KEY_DURATION_DAYS * 24U * 60U * 60U)

/* Key identity elements */

/*!
 * \def SATP_BRANCH_ID_SIZE
 * \brief Branch ID size in bytes.
 */
#define SATP_BRANCH_ID_SIZE 2U

/*!
 * \def SATP_DOMAIN_ID_SIZE
 * \brief Domain (Master) ID size in bytes.
 */
#define SATP_DOMAIN_ID_SIZE 2U

/*!
 * \def SATP_DEVICE_ID_SIZE
 * \brief Device ID size in bytes.
 */
#define SATP_DEVICE_ID_SIZE 4U

/*!
 * \def SATP_EPOCH_SIZE
 * \brief Epoch class size in bytes.
 */
#define SATP_EPOCH_SIZE 2U

/*!
* \def SATP_ERROR_MESSAGE_SIZE
* \brief The packet error message size
*/
#define SATP_ERROR_MESSAGE_SIZE 1U

/*!
* \def SATP_ERROR_SEQUENCE
* \brief The packet error sequence number
*/
#define SATP_ERROR_SEQUENCE 0xFF00000000000000ULL

/*!
* \def SATP_FLAG_SIZE
* \brief The packet flag size
*/
#define SATP_FLAG_SIZE 1

/*!
 * \def SATP_KEY_ID_SIZE
 * \brief Key ID size in bytes.
 */
#define SATP_KEY_ID_SIZE 4U

/*!
 * \def SATP_SERVICE_ID_SIZE
 * \brief Service ID size in bytes.
 */
#define SATP_SERVICE_ID_SIZE 2U

/*!
 * \def SATP_DID_SIZE
 * \brief The full sub-key ID size in bytes.
 */
#define SATP_DID_SIZE (SATP_DOMAIN_ID_SIZE + SATP_BRANCH_ID_SIZE + SATP_EPOCH_SIZE + SATP_SERVICE_ID_SIZE + SATP_DEVICE_ID_SIZE)

/*!
 * \def SATP_MID_SIZE
 * \brief The master key identity size in bytes.
 */
#define SATP_MID_SIZE (SATP_DOMAIN_ID_SIZE)

/*!
 * \def SATP_SID_SIZE
 * \brief The server ID size in bytes.
 */
#define SATP_SID_SIZE (SATP_DOMAIN_ID_SIZE + SATP_BRANCH_ID_SIZE)

/*!
 * \def SATP_KID_SIZE
 * \brief The key ID size in bytes.
 */
#define SATP_KID_SIZE (SATP_DID_SIZE + SATP_KEY_ID_SIZE)

/* key sizes */

/*!
 * \def SATP_DKEY_SIZE
 * \brief The client key size in bytes.
 */
#define SATP_DKEY_SIZE 32U

/*!
 * \def SATP_MKEY_SIZE
 * \brief The master key size in bytes.
 */
#define SATP_MKEY_SIZE 32U

/*!
 * \def SATP_SKEY_SIZE
 * \brief The server key size in bytes.
 */
#define SATP_SKEY_SIZE 32U

/*!
 * \def SATP_KTREE_SIZE
 * \brief	The key tree size in bytes.
 */
#define SATP_KTREE_SIZE (SATP_DKEY_SIZE * SATP_KEY_TREE_COUNT)

/*!
 * \def SATP_DKEY_ENCODED_SIZE
 * \brief The serialized device key size in bytes.
 */
#define SATP_DKEY_ENCODED_SIZE (SATP_KID_SIZE + SATP_SKEY_SIZE + SATP_EXPIRATION_SIZE + (SATP_DKEY_SIZE * SATP_KEY_TREE_COUNT))

/*!
 * \def SATP_MKEY_ENCODED_SIZE
 * \brief serialized master key size in bytes.
 */
#define SATP_MKEY_ENCODED_SIZE (SATP_MKEY_SIZE + SATP_MID_SIZE + SATP_EXPIRATION_SIZE)

/*!
 * \def SATP_SKEY_ENCODED_SIZE
 * \brief serialized server key size in bytes.
 */
#define SATP_SKEY_ENCODED_SIZE (SATP_SKEY_SIZE + SATP_SKEY_SIZE + SATP_SID_SIZE + SATP_EXPIRATION_SIZE)

/*!
 * \def SATP_STOK_SIZE
 * \brief The session token size in bytes.
 */
#define SATP_STOK_SIZE 32U

/* error code strings */

/** \cond DOXYGEN_NO_DOCUMENT */
/*! \def SATP_ERROR_STRING_DEPTH
 * \brief Number of entries in the error description table.
 */
#define SATP_ERROR_STRING_DEPTH 32U
/*! \def SATP_ERROR_STRING_WIDTH
 * \brief Storage width of each error description in bytes.
 */
#define SATP_ERROR_STRING_WIDTH 128U

/*! \brief Immutable native error descriptions. */
extern const char SATP_ERROR_STRINGS[SATP_ERROR_STRING_DEPTH][SATP_ERROR_STRING_WIDTH];
/** \endcond DOXYGEN_NO_DOCUMENT */

/*!
* \def SATP_MESSAGE_STRING_DEPTH
* \brief The depth of the SATP message string array
*/
#define SATP_MESSAGE_STRING_DEPTH 22U
/*!
* \def SATP_MESSAGE_STRING_WIDTH
* \brief The width of each SATP message string
*/
#define SATP_MESSAGE_STRING_WIDTH 128U

/** \cond DOXYGEN_NO_DOCUMENT */
/*! \brief Immutable native diagnostic descriptions. */
extern const char SATP_MESSAGE_STRINGS[SATP_MESSAGE_STRING_DEPTH][SATP_MESSAGE_STRING_WIDTH];
/** \endcond DOXYGEN_NO_DOCUMENT */

/*!
 * \enum satp_errors
 * \brief The SATP error values.
 * This enumeration defines the error codes returned by SATP functions.
 */
SATP_EXPORT_API typedef enum satp_errors
{
	satp_error_none = 0x00U,					/*!< No error was detected */
	satp_error_accept_fail = 0x01,				/*!< The socket accept failed */
	satp_error_authentication_failure = 0x02U,	/*!< The authentication failed */
	satp_error_authentication_success = 0x03U,	/*!< The authentication succeeded */
	satp_error_listen_fail = 0x04U,				/*!< The listener socket could not connect */
	satp_error_allocation_failure = 0x05U,		/*!< The memory could not be allocated */
	satp_error_bad_keep_alive = 0x06U,			/*!< The keep alive check failed */
	satp_error_cipher_auth_failure = 0x07U,		/*!< The cipher authentication has failed */
	satp_error_channel_down = 0x08U,			/*!< The communications channel has failed */
	satp_error_connection_failure = 0x09U,		/*!< The device could not make a connection to the remote host */
	satp_error_decryption_failure = 0x0AU,		/*!< The decryption authentication has failed */
	satp_error_device_unrecognized = 0x0BU,		/*!< The device identity is unrecognized */
	satp_error_establish_failure = 0x0CU,		/*!< The transmission failed at the key exchange establish phase */
	satp_error_hosts_exceeded = 0x0DU,			/*!< The server has run out of socket connections */
	satp_error_invalid_input = 0x0EU,			/*!< The input provided is invalid */
	satp_error_invalid_request = 0x0FU,			/*!< The packet flag was unexpected */
	satp_error_keep_alive_expired = 0x10U,		/*!< The keep alive has expired with no response */
	satp_error_kex_auth_failure = 0x11U,		/*!< The key exchange authentication has failed */
	satp_error_key_expired = 0x12U,				/*!< The SATP credential has expired */
	satp_error_key_not_recognized = 0x13U,		/*!< The key identity is not recognized */
	satp_error_listener_fail = 0x14U,			/*!< The listener function failed to initialize */
	satp_error_message_time_invalid = 0x15U,	/*!< The packet has valid time expired */
	satp_error_packet_expired = 0x16U,			/*!< The packet keep alive is invalid */
	satp_error_packet_unsequenced = 0x17U,		/*!< The packet was received out of sequence */
	satp_error_random_failure = 0x18U,			/*!< The random generator has failed */
	satp_error_receive_failure = 0x19U,			/*!< The receiver failed at the network layer */
	satp_error_transmit_failure = 0x1AU,		/*!< The transmitter failed at the network layer */
	satp_error_unknown_protocol = 0x1BU,		/*!< The protocol string was not recognized */
	satp_error_unsequenced = 0x1CU,				/*!< The packets sequence number is out of sync */
	satp_error_verify_failure = 0x1DU,			/*!< The expected data could not be verified */
	satp_error_disconnect_request = 0x1EU,		/*!< The remote host has disconnected */
	satp_error_general_failure = 0x1FU			/*!< A general failure occurred */
} satp_errors; /*!< Native status type. */

/*!
 * \enum satp_flags
 * \brief The SATP packet flag values.
 * This enumeration defines the flag values used in SATP packets to indicate the type and purpose of the packet.
 */
SATP_EXPORT_API typedef enum satp_flags
{
	satp_flag_none = 0x00U,						/*!< No flag was selected */
	satp_flag_connect_request = 0x01U,			/*!< The packet contains a connection request */
	satp_flag_connect_response = 0x02U,			/*!< The packet contains a connection response */
	satp_flag_connection_terminate = 0x03U,		/*!< Indicates that the connection is to be terminated */
	satp_flag_encrypted_message = 0x04U,		/*!< The packet contains an encrypted message */
	satp_flag_authentication_request = 0x05U,	/*!< The packet contains an authentication request */
	satp_flag_authentication_response = 0x06U,	/*!< The packet contains an authentication response */
	satp_flag_auth_verify = 0x08U,				/*!< The packet contains an authentication verify message */
	satp_flag_keepalive_request = 0x09U,		/*!< The packet is a keep alive request */
	satp_flag_session_established = 0x0AU,		/*!< Indicates that the session has been established */
	satp_flag_error_condition = 0xFFU,			/*!< Indicates that the connection experienced an error */
} satp_flags; /*!< Packet flag type. */

/*!
* \enum satp_messages
* \brief The logging message enumeration
*/
SATP_EXPORT_API typedef enum satp_messages
{
	satp_messages_none = 0x00U,						/*!< No configuration was specified */
	satp_messages_accept_fail = 0x01U,				/*!< The socket accept failed */
	satp_messages_listen_fail = 0x02U,				/*!< The listener socket could not connect */
	satp_messages_bind_fail = 0x03U,				/*!< The listener socket could not bind to the address */
	satp_messages_create_fail = 0x04U,				/*!< The listener socket could not be created */
	satp_messages_connect_success = 0x05U,			/*!< The server connected to a host */
	satp_messages_receive_fail = 0x06U,				/*!< The socket receive function failed */
	satp_messages_allocate_fail = 0x07U,			/*!< The server memory allocation request has failed */
	satp_messages_kex_fail = 0x08U,					/*!< The key exchange has experienced a failure */
	satp_messages_disconnect = 0x09U,				/*!< The server has disconnected the client */
	satp_messages_disconnect_fail = 0x0AU,			/*!< The server has disconnected the client due to an error */
	satp_messages_socket_message = 0x0BU,			/*!< The server has had a socket level error */
	satp_messages_queue_empty = 0x0CU,				/*!< The server has reached the maximum number of connections */
	satp_messages_listener_fail = 0x0DU,			/*!< The server listener socket has failed */
	satp_messages_sockalloc_fail = 0x0EU,			/*!< The server has run out of socket connections */
	satp_messages_decryption_fail = 0x0FU,			/*!< The message decryption has failed */
	satp_messages_keepalive_fail = 0x10U,			/*!< The keepalive function has failed */
	satp_messages_keepalive_timeout = 0x11U,		/*!< The keepalive period has been exceeded */
	satp_messages_connection_fail = 0x12U,			/*!< The connection failed or was interrupted */
	satp_messages_invalid_request = 0x13U,			/*!< The function received an invalid request */
	satp_messages_system_message = 0x14U,			/*!< The host encountered an error */
} satp_messages; /*!< Diagnostic message type. */

#if !defined(SATP_USE_RCS_ENCRYPTION)
/*! \struct satp_cipher_state
 * \brief AES-GCM directional session material; each record uses a fresh native AEAD context.
 * \warning Secret-bearing state; exclusively owned by the connection and erased on disposal.
 */
typedef struct satp_cipher_state
{
	uint8_t key[SATP_SKEY_SIZE];		/*!< Directional AES key. */
	uint8_t nonce[SATP_NONCE_SIZE];	/*!< Directional base nonce. */
	uint64_t lastseq;				/*!< Most recently reserved transmit record sequence. */
	bool used;						/*!< True after the first transmit sequence is reserved. */
	bool encrypt;						/*!< True for transmit state. */
	bool initialized;					/*!< True after key material has been installed. */
} satp_cipher_state; /*!< AES-GCM directional state type. */
#endif

/*!
 * \struct satp_connection_state
 * \brief The SATP socket connection state structure
 * \warning A dynamically allocated instance must satisfy QSC_SIMD_ALIGNMENT,
 * because accelerated RCS states can contain over-aligned SIMD members.
 * Use qsc_memutils_aligned_alloc() with qsc_memutils_aligned_free()
 * when this structure is heap-allocated; the ISA configuration must match QSC.
 */
SATP_EXPORT_API typedef struct satp_connection_state
{
	qsc_socket target;							/*!< The target socket structure */
	satp_cipher_state rxcpr;						/*!< The receive channel cipher state */
	satp_cipher_state txcpr;						/*!< The transmit channel cipher state */
	uint64_t rxseq;								/*!< The receive channels packet sequence number  */
	uint64_t txseq;								/*!< The transmit channels packet sequence number  */
	uint32_t cid;								/*!< The connection slot identifier */
	satp_flags exflag;							/*!< The KEX position flag */
	bool receiver;								/*!< The instance was initialized in listener mode */
} satp_connection_state; /*!< Native connection state type; do not copy active state. */

/*!
 * \struct satp_device_key
 * \brief The SATP device key structure.
 * This structure represents the SATP device key, which is derived from the server key.
 * It includes the device key identity, device derivation key, and an expiration time.
 */
SATP_EXPORT_API typedef struct satp_device_key
{
	uint8_t ktree[SATP_DKEY_SIZE * SATP_KEY_TREE_COUNT];	/*!< The secret-bearing device key inventory */
	uint8_t kid[SATP_KID_SIZE];	/*!< The device key identity, including its index */
	uint8_t stc[SATP_SKEY_SIZE]; /*!< The server's long term secret */
	uint64_t expiration;						/*!< Exclusive expiration boundary in UTC seconds from epoch */
	uint8_t* spass;								/*!< Borrowed pointer to SATP_HASH_SIZE passphrase bytes, not a precomputed verifier; not serialized */
} satp_device_key; /*!< Device credential type; caller owns the record. */

/*!
 * \struct satp_master_key
 * \brief The SATP master key structure.
 * This structure holds the SATP master key information, including the key identity, the master derivation key,
 * and the expiration time. The master key is used as the root from which branch keys are derived.
 */
SATP_EXPORT_API typedef struct satp_master_key
{
	uint8_t mdk[SATP_MKEY_SIZE];	/*!< The master derivation key */
	uint8_t mid[SATP_MID_SIZE];	/*!< Master key ID (domain identifier) */
	uint64_t expiration;						/*!< Exclusive expiration boundary in UTC seconds from epoch */
} satp_master_key; /*!< Master authority credential type. */

/*!
 * \struct satp_server_key
 * \brief The SATP server key structure.
 * This structure represents the SATP server key, which is derived from the master key. It contains the server's key identity,
 * server derivation key, and expiration time.
 */
SATP_EXPORT_API typedef struct satp_server_key
{
	uint8_t sdk[SATP_SKEY_SIZE]; /*!< The server derivation key */
	uint8_t sid[SATP_SID_SIZE];	/*!< Server key ID (domain+branch identifier) */
	uint8_t stc[SATP_SKEY_SIZE]; /*!< The server long term secret */
	uint64_t expiration;						/*!< Exclusive expiration boundary in UTC seconds from epoch */
} satp_server_key; /*!< Server credential type. */

/*!
 * \struct satp_keep_alive_state
 * \brief The SATP keep alive state structure.
 * This structure tracks the state of keep alive messages within SATP. It includes the epoch time when the last
 * keep alive message was sent, a packet sequence counter, and a flag indicating whether a response has been received.
 */
SATP_EXPORT_API typedef struct satp_keep_alive_state
{
	uint64_t etime;								/*!< The keep alive epoch time */
	uint64_t seqctr;							/*!< The keep alive packet sequence number */
	bool recd;									/*!< Indicates whether a keep alive response was received */
} satp_keep_alive_state; /*!< Keep-alive bookkeeping type. */

/*!
 * \struct satp_network_packet
 * \brief The SATP network packet structure.
 * This structure defines the format of a SATP network packet. It includes a packet flag, the message length,
 * a sequence number, a UTC timestamp for packet creation, and a pointer to the message data.
 */
SATP_EXPORT_API typedef struct satp_network_packet
{
	uint8_t flag;								/*!< The packet flag */
	uint32_t msglen;							/*!< The encoded body length in bytes */
	uint64_t sequence;							/*!< The packet sequence number */
	uint64_t utctime;							/*!< The packet creation time in UTC seconds from epoch */
	uint8_t* pmessage;							/*!< Borrowed body buffer; capacity is the caller responsibility */
} satp_network_packet; /*!< Native packet descriptor type; body storage is caller-owned. */

/*!
* \brief Close the network connection between hosts
*
* \param cns: A pointer to the connection state structure
* \param err: The error message
* \param notify: Notify the remote host connection is closing
*/
SATP_EXPORT_API void satp_connection_close(satp_connection_state* cns, satp_errors err, bool notify);

/*!
* \brief Reset the connection state
*
* \param cns: A pointer to the connection state structure
*/
SATP_EXPORT_API void satp_connection_dispose(satp_connection_state* cns);

/*!
 * \brief Decrypt an error message.
 *
 * \param cns A pointer to the SATP client state structure.
 * \param message [const] Complete serialized encrypted error packet of SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1 bytes.
 * \param merr A pointer to an \c satp_errors error value.
 *
 * \return Returns true if the message was decrypted successfully, false on failure.
 */
SATP_EXPORT_API bool satp_decrypt_error_message(satp_errors* merr, satp_connection_state* cns, const uint8_t* message);

/*!
 * \brief Decrypt an SATP packet.
 *
 * This function decrypts the message contained in the input SATP network packet using the client's current
 * decryption state, and copies the plaintext into the provided output buffer. The length of the decrypted
 * message is returned via the msglen parameter.
 *
 * \param cns A pointer to the SATP client state structure.
 * \param packetin [const] Complete packet with a readable msglen-byte body.
 * \param message Caller-owned output with at least packetin->msglen - SATP_MACTAG_SIZE bytes.
 * \param msglen Output-only length; set to zero on failure when non-null.
 *
 * \return SATP status; only a successful return authorizes use of output. Cipher failure requires session closure.
 * \note Receive calls on the same state must be serialized. Pass only complete records.
 * Cipher state is not guaranteed to be recoverable after a transformation failure.
 */
SATP_EXPORT_API satp_errors satp_decrypt_packet(satp_connection_state* cns, const satp_network_packet* packetin, uint8_t* message, size_t* msglen);

/*!
 * \brief Encrypt a message into an SATP packet.
 *
 * This function encrypts the provided plaintext message using the client's current transmit cipher state.
 * It then constructs an SATP network packet containing the encrypted message along with the appropriate
 * header fields (such as message length, sequence number, and UTC timestamp), and outputs the packet via the
 * provided structure.
 *
 * \param cns A pointer to the SATP client state structure.
 * \param message [const] The plaintext message to be encrypted.
 * \param msglen Plaintext length, from 1 to SATP_PLAINTEXT_MAX.
 * \param packetout Caller-owned packet with writable pmessage capacity of at least msglen + SATP_MACTAG_SIZE bytes.
 *
 * \return SATP status; the caller must not transmit output on failure. A cipher failure requires session closure.
 * \note Transmit calls, including close notification, must be serialized by the caller.
 * A successful transform reserves a record in the transmit state; send the entire frame in order.
 * Do not retry the transform or continue the session after a failed frame transmission.
 */
SATP_EXPORT_API satp_errors satp_encrypt_packet(satp_connection_state* cns, const uint8_t* message, size_t msglen, satp_network_packet* packetout);

/**
 * \brief Deserialize a client device key.
 * This function deserializes a byte array into a SATP device key structure.
 *
 * \param dkey Caller-owned output structure; the borrowed spass pointer is not assigned by deserialization.
 * \param input Borrowed readable SATP_DKEY_ENCODED_SIZE-byte record; caller verifies actual input length.
 */
SATP_EXPORT_API void satp_deserialize_device_key(satp_device_key* dkey, const uint8_t* input);

/**
 * \brief Serialize a client device key.
 * This function serializes a SATP device key structure into a byte array.
 *
 * \param output Caller-owned writable SATP_DKEY_ENCODED_SIZE-byte buffer.
 * \param dkey The input SATP device key structure.
 */
SATP_EXPORT_API void satp_serialize_device_key(uint8_t* output, const satp_device_key* dkey);

/**
 * \brief Return a string description of an SATP error code.
 * This function returns a human-readable string corresponding to the provided SATP error code.
 *
 * \param error The SATP error code.
 *
 * \return Returns a pointer to the error description string, or NULL if the error code is not recognized.
 */
SATP_EXPORT_API const char* satp_error_to_string(satp_errors error);

/**
 * \brief Extract a device key.
 * This function extracts a device key by hashing the server key and key identity.
 *
 * \param dk Writable SATP_DKEY_SIZE-byte output.
 * \param sk Readable SATP_SKEY_SIZE-byte server derivation key.
 * \param kid Readable SATP_KID_SIZE-byte key identity.
 * \return True on successful derivation; false on rejected parameters.
 */
SATP_EXPORT_API bool satp_extract_device_key(uint8_t* dk, const uint8_t* sk, const uint8_t* kid);

/*!
* \brief Get the error string description
*
* \param emsg: The message enumeration
*
* \return Returns a pointer to the message string or NULL
*/
SATP_EXPORT_API const char* satp_get_error_description(satp_messages emsg);

/*!
* \brief Log the message, socket error, and string description
*
* \param emsg: The message enumeration
* \param err: The socket exception enumeration
* \param msg: [const] The message string
*/
SATP_EXPORT_API void satp_log_error(satp_messages emsg, qsc_socket_exceptions err, const char* msg);

/*!
* \brief Log a system error message
*
* \param err: The system error enumerator
*/
SATP_EXPORT_API void satp_log_system_error(satp_errors err);

/*!
* \brief Log a message
*
* \param emsg: The message enumeration
*/
SATP_EXPORT_API void satp_log_message(satp_messages emsg);

/*!
* \brief Log a message and description
*
* \param emsg: The message enumeration
* \param msg: [const] The message string
*/
SATP_EXPORT_API void satp_log_write(satp_messages emsg, const char* msg);

/*!
* \brief Populate a packet structure with an error message
*
* \param packet: A pointer to the packet structure
* \param error: The error type
*/
SATP_EXPORT_API void satp_packet_error_message(satp_network_packet* packet, satp_errors error);

/**
 * \brief Deserialize a master key from a byte array.
 * This function deserializes a byte array into a SATP master key structure.
 *
 * \param mkey The output SATP master key structure.
 * \param input Borrowed readable SATP_MKEY_ENCODED_SIZE-byte record; caller verifies actual input length.
 */
SATP_EXPORT_API void satp_deserialize_master_key(satp_master_key* mkey, const uint8_t* input);

/**
 * \brief Serialize a master key into a byte array.
 * This function serializes a SATP master key structure into a byte array.
 *
 * \param output Caller-owned writable SATP_MKEY_ENCODED_SIZE-byte buffer.
 * \param mkey The input SATP master key structure.
 */
SATP_EXPORT_API void satp_serialize_master_key(uint8_t* output, const satp_master_key* mkey);

/**
 * \brief Deserialize a server key from a byte array.
 * This function deserializes a byte array into a SATP server key structure.
 *
 * \param skey The output SATP server key structure.
 * \param input Borrowed readable SATP_SKEY_ENCODED_SIZE-byte record; caller verifies actual input length.
 */
SATP_EXPORT_API void satp_deserialize_server_key(satp_server_key* skey, const uint8_t* input);

/**
 * \brief Serialize a server key into a byte array.
 * This function serializes a SATP server key structure into a byte array.
 *
 * \param output Caller-owned writable SATP_SKEY_ENCODED_SIZE-byte buffer.
 * \param skey The input SATP server key structure.
 */
SATP_EXPORT_API void satp_serialize_server_key(uint8_t* output, const satp_server_key* skey);

/**
 * \brief Increment the serialized key
 * This function clears a key at the current position and increments the kid counter.
 *
 * \param sdkey The input/output serialized device credential of SATP_DKEY_ENCODED_SIZE bytes.
 * 
 * \return Returns false if the increment fails; otherwise, returns true.
 */
SATP_EXPORT_API bool satp_increment_device_key(uint8_t* sdkey);

/*! \brief Generate a master credential with a checked UTC validity interval.
 * \param mkey Writable output; cleared on failure.
 * \param mid Readable SATP_MID_SIZE-byte domain identity.
 * \return True on success; false on invalid input, clock or entropy failure.
 * \note Inputs and output must not overlap. Expiration is exclusive.
 */
SATP_EXPORT_API bool satp_generate_master_key(satp_master_key* mkey, const uint8_t* mid);

/*! \brief Generate a scoped server credential with inherited expiration.
 * \param skey Writable output; cleared on failure.
 * \param mkey Borrowed, unexpired master credential.
 * \param sid Readable SATP_SID_SIZE-byte identity with the master's domain prefix.
 * \return True on success; false on invalid input, scope, clock, expiration or entropy failure.
 * \note Inputs and output must not overlap. The issuer must ensure identity uniqueness.
 */
SATP_EXPORT_API bool satp_generate_server_key(satp_server_key* skey, const satp_master_key* mkey, const uint8_t* sid);

/*! \brief Generate a device credential within its parent server scope.
 * \param dkey Writable output; erased on rejection, with expiration zero and spass NULL.
 * \param skey Borrowed, unexpired server credential.
 * \param did Readable SATP_DID_SIZE-byte identity with the server's domain and branch prefix.
 * \note Inputs and output must not overlap. No allocation or persistence is performed.
 * \warning The caller must check expiration before use and ensure unique enrollment identities.
 */
SATP_EXPORT_API void satp_generate_device_key(satp_device_key* dkey, const satp_server_key* skey, const uint8_t* did);

/**
 * \brief Clear a SATP network packet.
 * Resets the header fields and clears the associated body when its declared size is valid.
 * Does not release or change the caller-owned body pointer.
 *
 * \param packet A pointer to the SATP network packet to clear.
 */
SATP_EXPORT_API void satp_packet_clear(satp_network_packet* packet);

/*!
* \brief Populate a packet header and set the creation time
*
* \param packetout: A pointer to the output packet structure
* \param flag: The packet flag
* \param sequence: The packet sequence number
* \param msglen: The length of the message array
*/
SATP_EXPORT_API void satp_packet_header_create(satp_network_packet* packetout, satp_flags flag, uint64_t sequence, uint32_t msglen);

/**
 * \brief Deserialize a byte array into a SATP packet header.
 * This function converts a serialized byte array representing a SATP packet header into a structured SATP network packet.
 *
 * \param header Readable SATP_HEADER_SIZE-byte header.
 * \param packet A pointer to the SATP network packet structure to populate.
 */
SATP_EXPORT_API void satp_packet_header_deserialize(const uint8_t* header, satp_network_packet* packet);

/**
 * \brief Serialize a SATP packet header into a byte array.
 * This function converts a structured SATP network packet header into a serialized byte array for transmission.
 *
 * \param packet A pointer to the SATP network packet structure to serialize.
 * \param header Writable SATP_HEADER_SIZE-byte header buffer.
 */
SATP_EXPORT_API void satp_packet_header_serialize(const satp_network_packet* packet, uint8_t* header);

/*!
* \brief Validate a packet header and timestamp
*
* \param packetin: A pointer to the input packet structure
* \param pktflag: The packet flag
* \param sequence: The packet sequence number
* \param msglen: The length of the message array
*
* \return SATP status.
*/
SATP_EXPORT_API satp_errors satp_packet_header_validate(const satp_network_packet* packetin, satp_flags pktflag, uint64_t sequence, uint32_t msglen);

/**
 * \brief Set the local UTC seconds time in a SATP packet header.
 * This function updates the SATP packet header with the current UTC time (in seconds).
 *
 * \param packet A pointer to the SATP network packet structure.
 */
SATP_EXPORT_API void satp_packet_set_utc_time(satp_network_packet* packet);

/**
 * \brief Check if a SATP packet is received within the valid time threshold.
 * This function compares the UTC time in the SATP packet header against the local time to verify that the packet
 * was received within the allowed time threshold.
 *
 * \param packet A pointer to the SATP network packet structure.
 *
 * \return Returns true if the packet was received within the valid time threshold; otherwise, returns false.
 */
SATP_EXPORT_API bool satp_packet_time_valid(const satp_network_packet* packet);

/**
 * \brief Serialize a SATP packet into a byte array.
 * This function converts a SATP network packet into a contiguous byte stream suitable for network transmission.
 *
 * \param packet A pointer to the SATP network packet structure.
 * \param pstream Writable buffer of at least SATP_HEADER_SIZE + packet->msglen bytes.
 *
 * \return Serialized byte count, or zero for invalid metadata or pointers.
 * \warning Legacy interface: buffer capacity is not checked. Prefer satp_packet_to_stream_checked().
 */
SATP_EXPORT_API size_t satp_packet_to_stream(const satp_network_packet* packet, uint8_t* pstream);

/**
 * \brief Serialize a complete SATP frame using an explicit output capacity.
 * \param packet Borrowed packet with a readable msglen-byte body when msglen is nonzero.
 * \param pstream Caller-owned nonoverlapping output buffer.
 * \param capacity Available writable bytes in pstream.
 * \param written Output-only byte count, set to zero on failure.
 * \return True if the complete frame fits and is serialized; false without modifying output otherwise.
 * \note Neither the packet nor the output may overlap. The format is identical to the legacy interface.
 */
SATP_EXPORT_API bool satp_packet_to_stream_checked(const satp_network_packet* packet, uint8_t* pstream, size_t capacity, size_t* written);

/**
 * \brief Parse one complete, capacity-bounded SATP frame without modifying outputs on rejection.
 * \param pstream Borrowed input buffer containing exactly one frame.
 * \param stream_length Number of readable input bytes.
 * \param packet Caller-owned descriptor; pmessage points to a caller-owned nonoverlapping body buffer.
 * \param body_capacity Writable capacity of packet->pmessage, in bytes.
 * \return True on an exact, in-range frame; false if truncated, oversized or capacity-invalid.
 * \note This only validates framing. Authentication, sequencing and timestamp checks remain mandatory.
 */
SATP_EXPORT_API bool satp_stream_to_packet_checked(const uint8_t* pstream, size_t stream_length, satp_network_packet* packet, size_t body_capacity);


/**
 * \brief Send a plaintext SATP network error message 
 * Used only during key exchange, the connection close is sent over an encrypted tunnel
 *
 * \param sock Connected socket, borrowed for the send operation.
 * \param error Protocol error code.
 */
SATP_EXPORT_API void satp_send_network_error(const qsc_socket* sock, satp_errors error);

/**
 * \brief Deserialize a byte stream into a SATP network packet.
 * This function converts a contiguous byte stream into a structured SATP network packet.
 *
 * \param pstream Complete readable frame; caller must validate available length before calling.
 * \param packet Caller-owned packet with a body buffer large enough for the encoded length.
 * \warning Legacy interface: available input and body lengths are not checked. Prefer satp_stream_to_packet_checked().
 */
SATP_EXPORT_API void satp_stream_to_packet(const uint8_t* pstream, satp_network_packet* packet);

#endif
