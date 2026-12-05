// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// Messages protected on the links that need it, with the crypto of OSCORE (RFC 8613) without CoAP: the same keys,
// nonces and additional data, in a smaller frame. Only one way: each side has its own sender ID and sequence
// numbers.

#pragma once

#include "crypto.h"
#include "ucddl.h"

// Of each link, known by both sides from their configuration. A frame never says it: an attacker would send plain
// frames.
// LINK_PLAIN: the link protects the messages up to the receiver itself: private APN and VPN, DTLS of the modem...
enum link_policy {
	LINK_PLAIN,
	LINK_PROTECTED,
};

#define SECURE_ID_MAX 7

struct secure_ctx {
	uint8_t sender_key[AEAD_KEY];
	uint8_t recipient_key[AEAD_KEY];
	uint8_t common_iv[AEAD_NONCE];
	uint8_t sender_id[SECURE_ID_MAX];
	uint8_t recipient_id[SECURE_ID_MAX];
	uint8_t sender_id_len;
	uint8_t recipient_id_len;

	// A sequence number is never used twice with the same key, also after a reset: before seq reaches seq_limit, a
	// larger limit is stored, and the next start begins there. What is between is lost, not reused.
	uint64_t seq;
	uint64_t seq_limit;
	bool   (*store)(uint64_t limit);	// false: not stored, nothing is sent

	// Replay window of the receiver: the 32 last sequence numbers
	uint64_t replay_top;		// highest received + 1, 0: none yet
	uint32_t replay_bits;		// bit i: replay_top - 1 - i received
};

// Keys from the master secret and salt shared by the 2 sides, as RFC 8613 3.2. stored: the limit read at start,
// 0 the first time
bool secure_init(struct secure_ctx *c, const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                 const uint8_t *sender_id, size_t sender_id_len, const uint8_t *recipient_id, size_t recipient_id_len,
                 uint64_t stored, bool (*store)(uint64_t limit));

// The frame of an encoded message, in out. 0: error, nothing is sent
size_t secure_protect(struct secure_ctx *c, enum link_policy policy, const uint8_t *msg, size_t len, uint8_t *out,
                      size_t size);

// The encoded message of a frame, which points into frame or out. false: refused, not the policy of the link,
// replayed or changed
bool secure_unprotect(struct secure_ctx *c, enum link_policy policy, const uint8_t *frame, size_t len, uint8_t *out,
                      size_t size, struct ucddl_view *msg);
