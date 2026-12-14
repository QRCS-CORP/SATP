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

/*! \file satp.c
 * \brief Native SATP credential, packet and session support implementation.
 */

#include "satp.h"
#include "satpcipher.h"
#include "satpcredential.h"
#include "acp.h"
#include "intutils.h"
#include "memutils.h"
#include "timestamp.h"

#if defined(SATP_USE_RCS_ENCRYPTION)
	/*! \brief Compile-time protocol profile identifier. */
	const char SATP_CONFIG_STRING[SATP_CONFIG_SIZE + 1U] = "r01-satp-rcs256-keccak256";
#else
	/*! \brief Compile-time protocol profile identifier. */
	const char SATP_CONFIG_STRING[SATP_CONFIG_SIZE + 1U] = "r02-satp-aes256-keccak256";
#endif

/*! \brief Static protocol error descriptions indexed by satp_errors. */
const char SATP_ERROR_STRINGS[SATP_ERROR_STRING_DEPTH][SATP_ERROR_STRING_WIDTH] =
{
	"No error was detected",
	"The socket accept failed",
	"The authentication failed",
	"The authentication succeeded",
	"The listener socket could not connect",
	"The memory could not be allocated",
	"The keep alive check failed",
	"The cipher authentication has failed",
	"The communications channel has failed",
	"The device could not make a connection to the remote host",
	"The decryption authentication has failed",
	"The device identity is unrecognized",
	"The transmission failed at the key exchange establish phase",
	"The server has run out of socket connections",
	"The input provided is invalid",
	"The packet flag was unexpected",
	"The keep alive has expired with no response",
	"The key exchange authentication has failed",
	"The SATP credential has expired",
	"The key identity is not recognized",
	"The listener function failed to initialize",
	"The packet has valid time expired",
	"The packet keep alive is invalid",
	"The packet was received out of sequence",
	"The random generator has failed",
	"The receiver failed at the network layer",
	"The transmitter failed at the network layer",
	"The protocol string was not recognized",
	"The packets sequence number is out of sync",
	"The expected data could not be verified",
	"The remote host has disconnected",
	"A general failure occurred"
};

/*! \brief Static diagnostic descriptions indexed by satp_messages. */
const char SATP_MESSAGE_STRINGS[SATP_MESSAGE_STRING_DEPTH][SATP_MESSAGE_STRING_WIDTH] =
{
	"The operation completed successfully. ",
	"The socket server accept function failed. ",
	"The listener socket listener could not connect. ",
	"The listener socket could not bind to the address. ",
	"The listener socket could not be created. ",
	"The server is connected to remote host: ",
	"The socket receive function failed. ",
	"The server had a memory allocation failure. ",
	"The key exchange has experienced a failure. ",
	"The server has disconnected from the remote host: ",
	"The server has disconnected the client due to an error. ",
	"The server has had a socket level error: ",
	"The server has reached the maximum number of connections. ",
	"The server listener socket has failed. ",
	"The server has run out of socket connections. ",
	"The message decryption has failed. ",
	"The keepalive function has failed. ",
	"The keepalive period has been exceeded. ",
	"The connection failed or was interrupted. ",
	"The function received an invalid request. ",
	"The host encountered an error: "
};

#if !defined(SATP_USE_RCS_ENCRYPTION)
/*! \brief Install directional AES-GCM material.
 * \param state Owned destination state.
 * \param params Borrowed fixed-size key and nonce parameters.
 * \param encrypt True for transmit; false for receive.
 */
void satp_cipher_initialize(satp_cipher_state* state, const satp_cipher_keyparams* params, bool encrypt)
{
	if (state != NULL)
	{
		satp_cipher_dispose(state);

		if (params != NULL && params->key != NULL && params->nonce != NULL &&
			params->keylen == SATP_SKEY_SIZE && params->noncelen == SATP_NONCE_SIZE)
		{
			qsc_memutils_copy(state->key, params->key, SATP_SKEY_SIZE);
			qsc_memutils_copy(state->nonce, params->nonce, SATP_NONCE_SIZE);
			state->encrypt = encrypt;
			state->initialized = true;
		}
	}
}

/*! \brief Erase directional AES-GCM material.
 * \param state Owned state, or NULL.
 */
void satp_cipher_dispose(satp_cipher_state* state)
{
	if (state != NULL)
	{
		qsc_memutils_secure_erase((uint8_t*)state, sizeof(satp_cipher_state));
	}
}
#endif

/*! \brief Process a single authenticated record using the selected profile.
 * \param state Exclusively owned directional state.
 * \param output Caller-owned output buffer of the required profile-dependent size.
 * \param input Complete input buffer of the required profile-dependent size.
 * \param length Plaintext length in bytes.
 * \param header Complete serialized packet header.
 * \return True on successful transformation.
 */
bool satp_cipher_record_transform(satp_cipher_state* state, uint8_t* output, const uint8_t* input, size_t length, const uint8_t* header)
{
	bool res;

	res = false;

	if (state != NULL && output != NULL && input != NULL && header != NULL && length > 0U && length <= SATP_PLAINTEXT_MAX)
	{
#if defined(SATP_USE_RCS_ENCRYPTION)
		satp_cipher_set_associated(state, header, SATP_HEADER_SIZE);
		res = satp_cipher_transform(state, output, input, length);
#else
		uint64_t sequence;

		sequence = qsc_intutils_le8to64(header + sizeof(uint8_t) + sizeof(uint32_t));

		if (state->initialized == true && (state->encrypt == false || state->used == false || sequence > state->lastseq))
		{
			qsc_aes_gcm256_state ctx = { 0U };
			satp_cipher_keyparams kp = { 0U };
			uint8_t nonce[SATP_NONCE_SIZE] = { 0U };
			uint8_t seq[sizeof(uint64_t)] = { 0U };

			if (state->encrypt == true)
			{
				state->lastseq = sequence;
				state->used = true;
			}

			/* Bind a distinct nonce to each record sequence in this direction. */
			qsc_memutils_copy(nonce, state->nonce, sizeof(nonce));
			qsc_intutils_le64to8(seq, sequence);

			for (size_t i = 0U; i < sizeof(seq); ++i)
			{
				nonce[sizeof(nonce) - sizeof(seq) + i] ^= seq[i];
			}

			kp.key = state->key;
			kp.keylen = SATP_SKEY_SIZE;
			kp.nonce = nonce;
			kp.noncelen = sizeof(nonce);
			qsc_aes_gcm256_initialize(&ctx, &kp, state->encrypt);
			qsc_aes_gcm256_set_associated(&ctx, header, SATP_HEADER_SIZE);
			res = qsc_aes_gcm256_transform(&ctx, output, input, length);
			qsc_aes_gcm256_dispose(&ctx);
			qsc_memutils_secure_erase(nonce, sizeof(nonce));
			qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(kp));
		}
#endif
	}

	return res;
}

/*!
* \brief Close the network connection between hosts
*
* \param cns: A pointer to the connection state structure
* \param err: The error message
* \param notify: Notify the remote host connection is closing
*/
void satp_connection_close(satp_connection_state* cns, satp_errors err, bool notify)
{
	SATP_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		if (qsc_socket_is_connected(&cns->target) == true)
		{
			if (notify == true && cns->txseq != UINT64_MAX)
			{
				satp_network_packet resp = { 0U };

				/* build a disconnect message */
				cns->txseq += 1U;
				resp.flag = satp_flag_error_condition;
				resp.sequence = cns->txseq;
				resp.msglen = SATP_MACTAG_SIZE + 1U;
				satp_packet_set_utc_time(&resp);

				/* tunnel gets encrypted message */
				if (cns->exflag == satp_flag_session_established)
				{
					uint8_t spct[SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1U] = { 0U };
					uint8_t pmsg[1U] = { 0U };

					resp.pmessage = spct + SATP_HEADER_SIZE;
					satp_packet_header_serialize(&resp, spct);
					/* the error is the message */
					pmsg[0U] = (uint8_t)err;

					if (satp_cipher_record_transform(&cns->txcpr, resp.pmessage, pmsg, sizeof(pmsg), spct) == true)
					{
						(void)qsc_socket_send_all(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none);
					}
				}
				else
				{
					/* pre-established phase */
					uint8_t spct[SATP_HEADER_SIZE + 1U] = { 0U };

					resp.msglen = 1U;

					satp_packet_header_serialize(&resp, spct);
					spct[SATP_HEADER_SIZE] = (uint8_t)err;
					/* send the message */
					qsc_socket_send_all(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none);
				}
			}

		}

		/* Close the native handle even if the peer has disconnected. */
		(void)qsc_socket_close_socket(&cns->target);
	}
}

/*!
* \brief Reset the connection state
*
* \param cns: A pointer to the connection state structure
*/
void satp_connection_dispose(satp_connection_state* cns)
{
	SATP_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		satp_cipher_dispose(&cns->rxcpr);
		satp_cipher_dispose(&cns->txcpr);
		qsc_memutils_clear((uint8_t*)&cns->target, sizeof(qsc_socket));
		cns->rxseq = 0;
		cns->txseq = 0;
		cns->cid = 0;
		cns->exflag = satp_flag_none;
		cns->receiver = false;
	}
}

/*!
 * \brief Decrypt an error message.
 *
 * \param cns A pointer to the SATP client state structure.
 * \param message [const] Complete serialized encrypted error packet of SATP_HEADER_SIZE + SATP_MACTAG_SIZE + 1 bytes.
 * \param merr A pointer to an \c satp_errors error value.
 *
 * \return Returns true if the message was decrypted successfully, false on failure.
 */
bool satp_decrypt_error_message(satp_errors* merr, satp_connection_state* cns, const uint8_t* message)
{
	satp_network_packet pkt = { 0U };
	uint8_t dmsg[1U] = { 0U };
	satp_errors err;
	bool res;

	res = false;
	err = satp_error_invalid_input;

	if (merr != NULL && cns != NULL && message != NULL)
	{
		satp_packet_header_deserialize(message, &pkt);

		if (cns->exflag == satp_flag_session_established && cns->rxseq != UINT64_MAX &&
			pkt.sequence == cns->rxseq + 1U && pkt.flag == satp_flag_error_condition &&
			pkt.msglen == SATP_MACTAG_SIZE + 1U && satp_packet_time_valid(&pkt) == true)
		{
			if (satp_cipher_record_transform(&cns->rxcpr, dmsg, message + SATP_HEADER_SIZE, sizeof(dmsg), message) == true)
			{
				cns->rxseq += 1U;
				err = satp_error_invalid_request;

				if (dmsg[0U] < SATP_ERROR_STRING_DEPTH)
				{
					err = (satp_errors)dmsg[0U];
				}

				res = true;
			}
		}
	}

	if (merr != NULL)
	{
		*merr = err;
	}

	return res;
}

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
satp_errors satp_decrypt_packet(satp_connection_state* cns, const satp_network_packet* packetin, uint8_t* message, size_t* msglen)
{
	uint8_t hdr[SATP_HEADER_SIZE] = { 0U };
	size_t length;
	satp_errors err;

	err = satp_error_invalid_input;

	if (msglen != NULL)
	{
		*msglen = 0U;
	}

	if (cns != NULL && message != NULL && msglen != NULL && packetin != NULL && packetin->pmessage != NULL)
	{
		if (cns->exflag != satp_flag_session_established)
		{
			err = satp_error_channel_down;
		}
		else if (cns->rxseq == UINT64_MAX || packetin->sequence != cns->rxseq + 1U)
		{
			err = satp_error_unsequenced;
		}
		else if (packetin->flag != satp_flag_encrypted_message)
		{
			err = satp_error_invalid_request;
		}
		else if (satp_packet_time_valid(packetin) == false)
		{
			err = satp_error_packet_expired;
		}
		else if (packetin->msglen <= SATP_MACTAG_SIZE || packetin->msglen > SATP_MESSAGE_MAX)
		{
			err = satp_error_receive_failure;
		}
		else
		{
			length = packetin->msglen - SATP_MACTAG_SIZE;
			satp_packet_header_serialize(packetin, hdr);

			if (satp_cipher_record_transform(&cns->rxcpr, message, packetin->pmessage, length, hdr) == true)
			{
				cns->rxseq += 1U;
				*msglen = length;
				err = satp_error_none;
			}
			else
			{
				qsc_memutils_secure_erase(message, length);
				err = satp_error_cipher_auth_failure;
			}
		}
	}

	return err;
}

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
satp_errors satp_encrypt_packet(satp_connection_state* cns, const uint8_t* message, size_t msglen, satp_network_packet* packetout)
{
	uint8_t hdr[SATP_HEADER_SIZE] = { 0U };
	satp_errors err;

	err = satp_error_invalid_input;

	if (cns != NULL && message != NULL && packetout != NULL && packetout->pmessage != NULL && msglen > 0U && msglen <= SATP_PLAINTEXT_MAX)
	{
		if (cns->exflag != satp_flag_session_established)
		{
			err = satp_error_channel_down;
		}
		else if (cns->txseq == UINT64_MAX)
		{
			err = satp_error_unsequenced;
		}
		else
		{
			satp_packet_header_create(packetout, satp_flag_encrypted_message, cns->txseq + 1U, (uint32_t)msglen + SATP_MACTAG_SIZE);
			satp_packet_header_serialize(packetout, hdr);
			/* Reserve the sequence before invoking the cipher; a failed transform is not retryable. */
			cns->txseq += 1U;

			if (satp_cipher_record_transform(&cns->txcpr, packetout->pmessage, message, msglen, hdr) == true)
			{
				err = satp_error_none;
			}
			else
			{
				qsc_memutils_secure_erase(packetout->pmessage, packetout->msglen);
				packetout->msglen = 0U;
				packetout->flag = satp_flag_none;
				err = satp_error_cipher_auth_failure;
			}
		}
	}

	return err;
}

/*!
 * \brief Deserialize a client device key.
 * This function deserializes a byte array into a SATP device key structure.
 *
 * \param dkey Caller-owned output structure; the borrowed spass pointer is not assigned by deserialization.
 * \param input Borrowed readable SATP_DKEY_ENCODED_SIZE-byte record; caller verifies actual input length.
 */
void satp_deserialize_device_key(satp_device_key* dkey, const uint8_t* input)
{
	SATP_ASSERT(dkey != NULL);
	SATP_ASSERT(input != NULL);

	size_t pos;

	if (dkey != NULL && input != NULL)
	{
		qsc_memutils_copy(dkey->kid, input, SATP_KID_SIZE);
		pos = SATP_KID_SIZE;
		qsc_memutils_copy(dkey->stc, input + pos, SATP_SKEY_SIZE);
		pos += SATP_SKEY_SIZE;
		dkey->expiration = qsc_intutils_le8to64(input + pos);
		pos += SATP_EXPIRATION_SIZE;
		qsc_memutils_copy(dkey->ktree, input + pos, SATP_DKEY_SIZE * SATP_KEY_TREE_COUNT);
	}
}

/*!
 * \brief Serialize a client device key.
 * This function serializes a SATP device key structure into a byte array.
 *
 * \param output Caller-owned writable SATP_DKEY_ENCODED_SIZE-byte buffer.
 * \param dkey The input SATP device key structure.
 */
void satp_serialize_device_key(uint8_t* output, const satp_device_key* dkey)
{
	SATP_ASSERT(output != NULL);
	SATP_ASSERT(dkey != NULL);

	size_t pos;

	if (output != NULL && dkey != NULL)
	{
		qsc_memutils_copy(output, dkey->kid, SATP_KID_SIZE);
		pos = SATP_KID_SIZE;
		qsc_memutils_copy(output + pos, dkey->stc, SATP_SKEY_SIZE);
		pos += SATP_SKEY_SIZE;
		qsc_intutils_le64to8(output + pos, dkey->expiration);
		pos += SATP_EXPIRATION_SIZE;
		qsc_memutils_copy(output + pos, dkey->ktree, SATP_DKEY_SIZE * SATP_KEY_TREE_COUNT);
	}
}

/*!
 * \brief Deserialize a master key from a byte array.
 * This function deserializes a byte array into a SATP master key structure.
 *
 * \param mkey The output SATP master key structure.
 * \param input Borrowed readable SATP_MKEY_ENCODED_SIZE-byte record; caller verifies actual input length.
 */
void satp_deserialize_master_key(satp_master_key* mkey, const uint8_t* input)
{
	SATP_ASSERT(mkey != NULL);
	SATP_ASSERT(input != NULL);

	size_t pos;

	if (mkey != NULL && input != NULL)
	{
		qsc_memutils_copy(mkey->mid, input, SATP_MID_SIZE);
		pos = SATP_MID_SIZE;
		qsc_memutils_copy(mkey->mdk, input + pos, SATP_MKEY_SIZE);
		pos += SATP_MKEY_SIZE;
		mkey->expiration = qsc_intutils_le8to64(input + pos);
	}
}

/*!
 * \brief Serialize a master key into a byte array.
 * This function serializes a SATP master key structure into a byte array.
 *
 * \param output Caller-owned writable SATP_MKEY_ENCODED_SIZE-byte buffer.
 * \param mkey The input SATP master key structure.
 */
void satp_serialize_master_key(uint8_t* output, const satp_master_key* mkey)
{
	SATP_ASSERT(output != NULL);
	SATP_ASSERT(mkey != NULL);

	size_t pos;

	if (output != NULL && mkey != NULL)
	{
		qsc_memutils_copy(output, mkey->mid, SATP_MID_SIZE);
		pos = SATP_MID_SIZE;
		qsc_memutils_copy(output + pos, mkey->mdk, SATP_MKEY_SIZE);
		pos += SATP_MKEY_SIZE;
		qsc_intutils_le64to8(output + pos, mkey->expiration);
	}
}

/*!
 * \brief Deserialize a server key from a byte array.
 * This function deserializes a byte array into a SATP server key structure.
 *
 * \param skey The output SATP server key structure.
 * \param input Borrowed readable SATP_SKEY_ENCODED_SIZE-byte record; caller verifies actual input length.
 */
void satp_deserialize_server_key(satp_server_key* skey, const uint8_t* input)
{
	SATP_ASSERT(skey != NULL);
	SATP_ASSERT(input != NULL);

	size_t pos;

	if (skey != NULL && input != NULL)
	{
		qsc_memutils_copy(skey->sid, input, SATP_SID_SIZE);
		pos = SATP_SID_SIZE;
		qsc_memutils_copy(skey->stc, input + pos, SATP_SKEY_SIZE);
		pos += SATP_SKEY_SIZE;
		qsc_memutils_copy(skey->sdk, input + pos, SATP_SKEY_SIZE);
		pos += SATP_SKEY_SIZE;
		skey->expiration = qsc_intutils_le8to64(input + pos);
	}
}

/*!
 * \brief Serialize a server key into a byte array.
 * This function serializes a SATP server key structure into a byte array.
 *
 * \param output Caller-owned writable SATP_SKEY_ENCODED_SIZE-byte buffer.
 * \param skey The input SATP server key structure.
 */
void satp_serialize_server_key(uint8_t* output, const satp_server_key* skey)
{
	SATP_ASSERT(output != NULL);
	SATP_ASSERT(skey != NULL);

	size_t pos;

	if (output != NULL && skey != NULL)
	{
		qsc_memutils_copy(output, skey->sid, SATP_SID_SIZE);
		pos = SATP_SID_SIZE;
		qsc_memutils_copy(output + pos, skey->stc, SATP_SKEY_SIZE);
		pos += SATP_SKEY_SIZE;
		qsc_memutils_copy(output + pos, skey->sdk, SATP_SKEY_SIZE);
		pos += SATP_SKEY_SIZE;
		qsc_intutils_le64to8(output + pos, skey->expiration);
	}
}

/*!
 * \brief Increment the serialized key
 * This function clears a key at the current position and increments the kid counter.
 *
 * \param sdkey The input/output serialized device credential of SATP_DKEY_ENCODED_SIZE bytes.
 * 
 * \return Returns false if the increment fails; otherwise, returns true.
 */
bool satp_increment_device_key(uint8_t* sdkey)
{
	SATP_ASSERT(sdkey != NULL);

	uint8_t* kid;
	uint32_t ctr;
	bool res;

	res = false;

	if (sdkey != NULL)
	{
		/* get the key id */
		kid = sdkey;
		ctr = qsc_intutils_be8to32(kid + SATP_DID_SIZE);

		if (ctr < SATP_KEY_TREE_COUNT)
		{
			/* clear the key at the current position */
			qsc_memutils_secure_erase(sdkey + SATP_KID_SIZE + SATP_SKEY_SIZE + SATP_EXPIRATION_SIZE + (ctr * SATP_DKEY_SIZE), SATP_DKEY_SIZE);
			/* increment and write the new key index to the kid */
			++ctr;
			qsc_intutils_be32to8(sdkey + SATP_DID_SIZE, ctr);
			res = true;
		}
	}

	return res;
}

/*!
* \brief Get the error string description
*
* \param emsg: The message enumeration
*
* \return Returns a pointer to the message string or NULL
*/
const char* satp_get_error_description(satp_messages emsg)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)emsg <= (uint32_t)satp_messages_system_message)
	{
		dsc = SATP_MESSAGE_STRINGS[(size_t)emsg];
	}

	return dsc;
}

/*!
* \brief Log a system error message
*
* \param err: The system error enumerator
*/
void satp_log_system_error(satp_errors err)
{
	char mtmp[SATP_ERROR_STRING_WIDTH * 2] = { 0 };
	const char* perr;
	const char* pmsg;

	pmsg = satp_error_to_string(err);
	perr = satp_get_error_description(satp_messages_system_message);

	if (pmsg != NULL && perr != NULL)
	{
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), perr);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), pmsg);
		satp_logger_write(mtmp);
	}
}

/*!
* \brief Log the message, socket error, and string description
*
* \param emsg: The message enumeration
* \param err: The socket exception enumeration
* \param msg: [const] The message string
*/
void satp_log_error(satp_messages emsg, qsc_socket_exceptions err, const char* msg)
{
	SATP_ASSERT(msg != NULL);

	char mtmp[SATP_ERROR_STRING_WIDTH * 2] = { 0 };
	const char* perr;
	const char* phdr;
	const char* pmsg;

	pmsg = satp_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
			satp_logger_write(mtmp);
		}
		else
		{
			satp_logger_write(pmsg);
		}
	}

	phdr = satp_get_error_description(satp_messages_socket_message);
	perr = qsc_socket_error_to_string(err);

	if (pmsg != NULL && perr != NULL)
	{
		qsc_stringutils_clear_string(mtmp);
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), phdr);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), perr);
		satp_logger_write(mtmp);
	}
}

/*!
* \brief Log a message
*
* \param emsg: The message enumeration
*/
void satp_log_message(satp_messages emsg)
{
	const char* msg = satp_get_error_description(emsg);

	if (msg != NULL)
	{
		satp_logger_write(msg);
	}
}

/*!
* \brief Log a message and description
*
* \param emsg: The message enumeration
* \param msg: [const] The message string
*/
void satp_log_write(satp_messages emsg, const char* msg)
{
	SATP_ASSERT(msg != NULL);

	const char* pmsg = satp_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			char mtmp[SATP_ERROR_STRING_WIDTH + 1U] = { 0 };

			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);

			if ((qsc_stringutils_string_size(msg) + qsc_stringutils_string_size(mtmp)) < sizeof(mtmp))
			{
				qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
				satp_logger_write(mtmp);
			}
		}
		else
		{
			satp_logger_write(pmsg);
		}
	}
}

/*!
* \brief Populate a packet structure with an error message
*
* \param packet: A pointer to the packet structure
* \param error: The error type
*/
void satp_packet_error_message(satp_network_packet* packet, satp_errors error)
{
	SATP_ASSERT(packet != NULL);

	if (packet != NULL && packet->pmessage != NULL)
	{
		packet->flag = satp_flag_error_condition;
		packet->msglen = SATP_ERROR_MESSAGE_SIZE;
		packet->sequence = SATP_ERROR_SEQUENCE;
		packet->pmessage[0] = (uint8_t)error;
		satp_packet_set_utc_time(packet);
	}
}

/*!
 * \brief Return a string description of an SATP error code.
 * This function returns a human-readable string corresponding to the provided SATP error code.
 *
 * \param error The SATP error code.
 *
 * \return Returns a pointer to the error description string, or NULL if the error code is not recognized.
 */
const char* satp_error_to_string(satp_errors error)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)error < SATP_ERROR_STRING_DEPTH)
	{
		dsc = SATP_ERROR_STRINGS[(size_t)error];
	}

	return dsc;
}

/*!
 * \brief Extract a device key.
 * This function extracts a device key by hashing the server key and key identity.
 *
 * \param dk Writable SATP_DKEY_SIZE-byte output.
 * \param sk Readable SATP_SKEY_SIZE-byte server derivation key.
 * \param kid Readable SATP_KID_SIZE-byte key identity.
 * \return True on successful derivation; false on rejected parameters.
 */
bool satp_extract_device_key(uint8_t* dk, const uint8_t* sk, const uint8_t* kid)
{
	SATP_ASSERT(dk != NULL);
	SATP_ASSERT(sk != NULL);
	SATP_ASSERT(kid != NULL);

	uint32_t kidx;
	bool res;

	res = false;

	if (dk != NULL && sk != NULL && kid != NULL)
	{
		/* get the current key index and key pointer */
		kidx = qsc_intutils_be8to32(kid + SATP_DID_SIZE);

		if (kidx < SATP_KEY_TREE_COUNT)
		{
			qsc_cshake256_compute(dk, SATP_DKEY_SIZE, sk, SATP_SKEY_SIZE, NULL, 0U, kid, SATP_KID_SIZE);
			res = true;
		}
	}

	return res;
}

/*! \brief Check whether a credential is valid at the current UTC time.
 * \param expiration Exclusive Unix epoch expiration.
 * \return True when the clock is valid and the expiration is strictly in the future.
 */
bool satp_credential_expiration_valid(uint64_t expiration)
{
	uint64_t now;

	now = qsc_timestamp_epochtime_seconds();

	return now != 0U && now < expiration;
}

/*! \brief Issue a device credential within its parent server scope.
 * \param dkey Writable output; cleared on failure, with no borrowed passphrase retained.
 * \param skey Borrowed parent server credential.
 * \param did Readable SATP_DID_SIZE-byte identity.
 * \return True on successful issuance; false on invalid scope, expiration or input.
 * \note Inputs and output do not overlap. Identity uniqueness is the issuer's responsibility.
 */
bool satp_generate_device_key_checked(satp_device_key* dkey, const satp_server_key* skey, const uint8_t* did)
{
	bool res;

	res = false;

	if (dkey != NULL)
	{
		qsc_memutils_secure_erase(dkey, sizeof(*dkey));
		dkey->spass = NULL;

		if (skey != NULL && did != NULL && satp_credential_expiration_valid(skey->expiration) == true &&
			qsc_memutils_are_equal(skey->sid, did, SATP_SID_SIZE) == true)
		{
			qsc_memutils_copy(dkey->kid, did, SATP_DID_SIZE);
			qsc_memutils_copy(dkey->stc, skey->stc, SATP_SKEY_SIZE);
			dkey->expiration = skey->expiration;

			for (size_t i = 0U; i < SATP_KEY_TREE_COUNT; ++i)
			{
				qsc_cshake256_compute(dkey->ktree + (i * SATP_DKEY_SIZE), SATP_DKEY_SIZE, skey->sdk, SATP_SKEY_SIZE, NULL, 0U, dkey->kid, SATP_KID_SIZE);
				qsc_intutils_be8increment(dkey->kid + SATP_DID_SIZE, SATP_KEY_ID_SIZE);
			}

			qsc_memutils_secure_erase(dkey->kid + SATP_DID_SIZE, SATP_KEY_ID_SIZE);
			res = true;
		}
	}

	return res;
}

/*! \brief Generate a device key-set using the legacy void interface.
 * \param dkey Writable output; expiration is zero on rejection.
 * \param skey Borrowed valid server credential.
 * \param did Readable SATP_DID_SIZE-byte identity matching the server scope.
 * \note Inputs and output must not overlap; the passphrase pointer is set to NULL.
 */
void satp_generate_device_key(satp_device_key* dkey, const satp_server_key* skey, const uint8_t* did)
{
	(void)satp_generate_device_key_checked(dkey, skey, did);
}

/*! \brief Generate a master credential with a checked UTC validity interval.
 * \param mkey Writable output; cleared on failure.
 * \param mid Readable SATP_MID_SIZE-byte domain identity.
 * \return True on success; false on invalid input, time or entropy failure.
 * \note Inputs and output must not overlap.
 */
bool satp_generate_master_key(satp_master_key* mkey, const uint8_t* mid)
{
	uint8_t rnd[SATP_MKEY_SIZE] = { 0U };
	uint64_t now;
	bool res;

	res = false;

	if (mkey != NULL)
	{
		qsc_memutils_secure_erase(mkey, sizeof(*mkey));
		now = qsc_timestamp_epochtime_seconds();

		if (mid != NULL && now != 0U && now <= UINT64_MAX - SATP_KEY_DURATION_SECONDS &&
			qsc_acp_generate(rnd, sizeof(rnd)) == true)
		{
			qsc_memutils_copy(mkey->mdk, rnd, SATP_MKEY_SIZE);
			qsc_memutils_copy(mkey->mid, mid, SATP_MID_SIZE);
			mkey->expiration = now + SATP_KEY_DURATION_SECONDS;
			res = true;
		}
	}

	qsc_memutils_secure_erase(rnd, sizeof(rnd));

	return res;
}

/*! \brief Generate a scoped server credential with inherited expiration.
 * \param skey Writable output; cleared on failure.
 * \param mkey Borrowed valid master credential.
 * \param sid Readable SATP_SID_SIZE-byte identity matching the master domain.
 * \return True on success; false on invalid input, scope, time or entropy failure.
 * \note Inputs and output must not overlap.
 */
bool satp_generate_server_key(satp_server_key* skey, const satp_master_key* mkey, const uint8_t* sid)
{
	uint8_t salt[SATP_SALT_SIZE] = { 0U };
	bool res;

	res = false;

	if (skey != NULL)
	{
		qsc_memutils_secure_erase(skey, sizeof(*skey));

		if (mkey != NULL && sid != NULL && satp_credential_expiration_valid(mkey->expiration) == true &&
			qsc_memutils_are_equal(mkey->mid, sid, SATP_MID_SIZE) == true && qsc_acp_generate(salt, sizeof(salt)) == true)
		{
			qsc_cshake256_compute(skey->sdk, SATP_SKEY_SIZE, mkey->mdk, (size_t)SATP_MKEY_SIZE, (const uint8_t*)SATP_CONFIG_STRING, SATP_CONFIG_SIZE, sid, SATP_SID_SIZE);
			qsc_memutils_copy(skey->sid, sid, SATP_SID_SIZE);
			qsc_memutils_copy(skey->stc, salt, sizeof(salt));
			skey->expiration = mkey->expiration;
			res = true;
		}
	}

	qsc_memutils_secure_erase(salt, sizeof(salt));

	return res;
}

/*!
 * \brief Clear a SATP network packet.
 * Resets the header fields and clears the associated body when its declared size is valid.
 * Does not release or change the caller-owned body pointer.
 *
 * \param packet A pointer to the SATP network packet to clear.
 */
void satp_packet_clear(satp_network_packet* packet)
{
	SATP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		if (packet->pmessage != NULL && packet->msglen != 0U && packet->msglen <= SATP_MESSAGE_MAX)
		{
			qsc_memutils_clear(packet->pmessage, packet->msglen);
		}

		packet->flag = (uint8_t)satp_flag_none;
		packet->msglen = 0U;
		packet->sequence = 0U;
		packet->utctime = 0U;
	}
}

/*!
* \brief Populate a packet header and set the creation time
*
* \param packetout: A pointer to the output packet structure
* \param flag: The packet flag
* \param sequence: The packet sequence number
* \param msglen: The length of the message array
*/
void satp_packet_header_create(satp_network_packet* packetout, satp_flags flag, uint64_t sequence, uint32_t msglen)
{
	if (packetout != NULL)
	{
		packetout->flag = (uint8_t)flag;
		packetout->sequence = sequence;
		packetout->msglen = msglen;
		satp_packet_set_utc_time(packetout);
	}
}

/*!
 * \brief Deserialize a byte array into a SATP packet header.
 * This function converts a serialized byte array representing a SATP packet header into a structured SATP network packet.
 *
 * \param header Readable SATP_HEADER_SIZE-byte header.
 * \param packet A pointer to the SATP network packet structure to populate.
 */
void satp_packet_header_deserialize(const uint8_t* header, satp_network_packet* packet)
{
	SATP_ASSERT(header != NULL);
	SATP_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		packet->flag = header[0U];
		packet->msglen = qsc_intutils_le8to32(header + sizeof(uint8_t));
		packet->sequence = qsc_intutils_le8to64(header + sizeof(uint8_t) + sizeof(uint32_t));
		packet->utctime = qsc_intutils_le8to64(header + sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint64_t));
	}
}

/*!
 * \brief Serialize a SATP packet header into a byte array.
 * This function converts a structured SATP network packet header into a serialized byte array for transmission.
 *
 * \param packet A pointer to the SATP network packet structure to serialize.
 * \param header Writable SATP_HEADER_SIZE-byte header buffer.
 */
void satp_packet_header_serialize(const satp_network_packet* packet, uint8_t* header)
{
	SATP_ASSERT(packet != NULL);
	SATP_ASSERT(header != NULL);

	if (packet != NULL && header != NULL)
	{
		header[0U] = packet->flag;
		qsc_intutils_le32to8(header + sizeof(uint8_t), packet->msglen);
		qsc_intutils_le64to8(header + sizeof(uint8_t) + sizeof(uint32_t), packet->sequence);
		qsc_intutils_le64to8(header + sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint64_t), packet->utctime);
	}
}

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
satp_errors satp_packet_header_validate(const satp_network_packet* packetin, satp_flags pktflag, uint64_t sequence, uint32_t msglen)
{
	satp_errors merr;

	merr = satp_error_invalid_input;

	if (packetin != NULL && packetin->pmessage != NULL)
	{
		if (packetin->flag == satp_flag_error_condition)
		{
			merr = satp_error_invalid_request;

			if (packetin->msglen == SATP_ERROR_MESSAGE_SIZE &&
				packetin->pmessage[0U] != satp_error_none && packetin->pmessage[0U] != satp_error_authentication_success &&
				packetin->pmessage[0U] < SATP_ERROR_STRING_DEPTH)
			{
				merr = (satp_errors)packetin->pmessage[0U];
			}
		}
		else
		{
			if (satp_packet_time_valid(packetin) == true)
			{
				if (packetin->msglen == msglen)
				{
					if (packetin->sequence == sequence)
					{
						if (packetin->flag == pktflag)
						{
							merr = satp_error_none;
						}
						else
						{
							merr = satp_error_invalid_request;
						}
					}
					else
					{
						merr = satp_error_packet_unsequenced;
					}
				}
				else
				{
					merr = satp_error_receive_failure;
				}
			}
			else
			{
				merr = satp_error_message_time_invalid;
			}
		}
	}

	return merr;
}

/*!
 * \brief Set the local UTC seconds time in a SATP packet header.
 * This function updates the SATP packet header with the current UTC time (in seconds).
 *
 * \param packet A pointer to the SATP network packet structure.
 */
void satp_packet_set_utc_time(satp_network_packet* packet)
{
	SATP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->utctime = qsc_timestamp_datetime_utc();
	}
}

/*!
 * \brief Check if a SATP packet is received within the valid time threshold.
 * This function compares the UTC time in the SATP packet header against the local time to verify that the packet
 * was received within the allowed time threshold.
 *
 * \param packet A pointer to the SATP network packet structure.
 *
 * \return Returns true if the packet was received within the valid time threshold; otherwise, returns false.
 */
bool satp_packet_time_valid(const satp_network_packet* packet)
{
	SATP_ASSERT(packet != NULL);

	uint64_t ltime;
	bool res;

	res = false;

	if (packet != NULL)
	{
		ltime = qsc_timestamp_datetime_utc();

		/* two-way variance to account for differences in system clocks */
		if (ltime > 0U && ltime < UINT64_MAX &&
			UINT64_MAX - packet->utctime >= SATP_PACKET_TIME_THRESHOLD &&
			packet->utctime >= SATP_PACKET_TIME_THRESHOLD)
		{
			res = (ltime >= packet->utctime - SATP_PACKET_TIME_THRESHOLD && ltime <= packet->utctime + SATP_PACKET_TIME_THRESHOLD);
		}
	}

	return res;
}

/*!
 * \brief Serialize a SATP packet into a byte array.
 * This function converts a SATP network packet into a contiguous byte stream suitable for network transmission.
 *
 * \param packet A pointer to the SATP network packet structure.
 * \param pstream Writable buffer of at least SATP_HEADER_SIZE + packet->msglen bytes.
 *
 * \return Serialized byte count, or zero for invalid metadata or pointers.
 */
size_t satp_packet_to_stream(const satp_network_packet* packet, uint8_t* pstream)
{
	size_t res;

	res = 0U;

	if (packet != NULL && pstream != NULL && packet->msglen <= SATP_MESSAGE_MAX &&
		(packet->msglen == 0U || packet->pmessage != NULL))
	{
		satp_packet_header_serialize(packet, pstream);

		if (packet->msglen != 0U)
		{
			qsc_memutils_copy(pstream + SATP_HEADER_SIZE, packet->pmessage, packet->msglen);
		}

		res = SATP_HEADER_SIZE + packet->msglen;
	}

	return res;
}

/*! \brief Serialize a complete packet with checked destination capacity.
 * \param packet Borrowed packet whose body must be readable for msglen bytes.
 * \param pstream Writable output not overlapping the packet or body.
 * \param capacity Number of bytes writable at pstream.
 * \param written Output-only serialized length; zero on failure.
 * \return True on complete encoding; false on invalid arguments or capacity.
 */
bool satp_packet_to_stream_checked(const satp_network_packet* packet, uint8_t* pstream, size_t capacity, size_t* written)
{
	size_t required;
	bool result;

	result = false;

	if (written != NULL)
	{
		*written = 0U;
	}

	if (packet != NULL && pstream != NULL && written != NULL &&
		packet->msglen <= SATP_MESSAGE_MAX &&
		(packet->msglen == 0U || packet->pmessage != NULL))
	{
		required = SATP_HEADER_SIZE + (size_t)packet->msglen;

		if (capacity >= required)
		{
			satp_packet_header_serialize(packet, pstream);

			if (packet->msglen != 0U)
			{
				qsc_memutils_copy(pstream + SATP_HEADER_SIZE, packet->pmessage, packet->msglen);
			}

			*written = required;
			result = true;
		}
	}

	return result;
}

/*! \brief Decode one complete SATP frame within explicit readable and writable capacities.
 * \param pstream Readable complete frame, not overlapping packet or packet->pmessage.
 * \param stream_length Number of bytes readable at pstream.
 * \param packet Caller-owned output descriptor; pmessage points to the writable body.
 * \param body_capacity Available writable bytes in packet->pmessage.
 * \return True if the frame is complete and fits; false leaving outputs unchanged.
 * \note Framing validation does not authenticate or otherwise authorize the packet.
 */
bool satp_stream_to_packet_checked(const uint8_t* pstream, size_t stream_length, satp_network_packet* packet, size_t body_capacity)
{
	satp_network_packet decoded = { 0U };
	bool result;

	result = false;

	if (pstream != NULL && packet != NULL && stream_length >= SATP_HEADER_SIZE)
	{
		satp_packet_header_deserialize(pstream, &decoded);

		if (decoded.msglen <= SATP_MESSAGE_MAX &&
			stream_length == SATP_HEADER_SIZE + (size_t)decoded.msglen &&
			body_capacity >= decoded.msglen &&
			(decoded.msglen == 0U || packet->pmessage != NULL))
		{
			if (decoded.msglen != 0U)
			{
				qsc_memutils_copy(packet->pmessage, pstream + SATP_HEADER_SIZE, decoded.msglen);
			}

			packet->flag = decoded.flag;
			packet->msglen = decoded.msglen;
			packet->sequence = decoded.sequence;
			packet->utctime = decoded.utctime;
			result = true;
		}
	}

	return result;
}

/*!
 * \brief Send a plaintext SATP network error message 
 * Used only during key exchange, the connection close is sent over an encrypted tunnel
 *
 * \param sock Connected socket, borrowed for the send operation.
 * \param error Protocol error code.
 */
void satp_send_network_error(const qsc_socket* sock, satp_errors error)
{
	SATP_ASSERT(sock != NULL);

	if (sock != NULL && qsc_socket_is_connected(sock) == true)
	{
		satp_network_packet resp = { 0 };
		uint8_t spct[SATP_HEADER_SIZE + SATP_ERROR_MESSAGE_SIZE] = { 0 };

		resp.pmessage = spct + SATP_HEADER_SIZE;
		satp_packet_error_message(&resp, error);
		satp_packet_header_serialize(&resp, spct);
		qsc_socket_send_all(sock, spct, sizeof(spct), qsc_socket_send_flag_none);
	}
}

/*!
 * \brief Deserialize a byte stream into a SATP network packet.
 * This function converts a contiguous byte stream into a structured SATP network packet.
 *
 * \param pstream Complete readable frame; caller must validate available length before calling.
 * \param packet Caller-owned packet with a body buffer large enough for the encoded length.
 */
void satp_stream_to_packet(const uint8_t* pstream, satp_network_packet* packet)
{
	if (packet != NULL && pstream != NULL)
	{
		satp_packet_header_deserialize(pstream, packet);

		if (packet->msglen <= SATP_MESSAGE_MAX && (packet->msglen == 0U || packet->pmessage != NULL))
		{
			if (packet->msglen != 0U)
			{
				qsc_memutils_copy(packet->pmessage, pstream + SATP_HEADER_SIZE, packet->msglen);
			}
		}
		else
		{
			packet->flag = satp_flag_none;
			packet->msglen = 0U;
			packet->sequence = 0U;
			packet->utctime = 0U;
		}
	}
}
