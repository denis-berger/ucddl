// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "secure-msg.h"
#include "secure.h"

// -----------------------------------------------------------------------------

#define ALG_AEAD 10		// AES-CCM-16-64-128
#define PIV_MAX  5
#define SEQ_MAX  0xffffffffffu	// 5 bytes. Above: a new master secret, or a new salt
#define SEQ_STEP 100		// sequence numbers between 2 writes of the limit

#define VIEW(p, n) ((struct ucddl_view){ (const uint8_t *)(p), (n) })

// -----------------------------------------------------------------------------

static bool derive(const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                   const uint8_t *id, size_t id_len, uint8_t type, uint8_t *out, uint8_t len)
{
	// id_context: nil
	const struct sec_info info = {
		.id       = VIEW(id, id_len),
		.alg_aead = ALG_AEAD,
		.type     = { type },
		.L        = len,
	};
	uint8_t          buf[32];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));

	return ucddl_enc(&e, &sec_info_msg, &info)
		   && hkdf_sha256(salt, salt_len, secret, secret_len, buf, e.len, out, len);
}

bool secure_init(struct secure_ctx *c, const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                 const uint8_t *sender_id, size_t sender_id_len, const uint8_t *recipient_id, size_t recipient_id_len,
                 uint64_t stored, bool (*store)(uint64_t limit))
{
	if (sender_id_len > SECURE_ID_MAX || recipient_id_len > SECURE_ID_MAX)
		return false;

	*c = (struct secure_ctx){
		.sender_id_len    = sender_id_len,
		.recipient_id_len = recipient_id_len,
		.seq              = stored,
		.seq_limit        = stored,
		.store            = store,
	};
	if (sender_id_len != 0)		// memcpy() from NULL is undefined, also for 0 bytes
		memcpy(c->sender_id, sender_id, sender_id_len);
	if (recipient_id_len != 0)
		memcpy(c->recipient_id, recipient_id, recipient_id_len);
	return derive(secret, secret_len, salt, salt_len, sender_id, sender_id_len, 0, c->sender_key, AEAD_KEY) &&
	       derive(secret, secret_len, salt, salt_len, recipient_id, recipient_id_len, 0, c->recipient_key, AEAD_KEY) &&
	       derive(secret, secret_len, salt, salt_len, NULL, 0, 1, c->common_iv, AEAD_NONCE);
}

// RFC 8613 5.2: size of the ID, ID and sequence number padded with zeros on the left, then xor the common IV
static void nonce(const struct secure_ctx *c, const uint8_t *id, size_t id_len, const uint8_t *piv, size_t piv_len,
                  uint8_t out[AEAD_NONCE])
{
	memset(out, 0, AEAD_NONCE);
	out[0] = (uint8_t)id_len;
	memcpy(out + 1 + SECURE_ID_MAX - id_len, id, id_len);
	memcpy(out + AEAD_NONCE - piv_len, piv, piv_len);
	for (int i = 0; i < AEAD_NONCE; i++)
		out[i] ^= c->common_iv[i];
}

// RFC 8613 5.4: Enc_structure, with the ID and sequence number of the sender
static size_t aad(const struct ucddl_view *kid, const struct ucddl_view *piv, uint8_t *buf, size_t size)
{
	const struct sec_Enc_structure s = { .external_aad = { { ALG_AEAD }, *kid, *piv } };
	struct ucbor_enc               e;

	ucbor_enc_init(&e, buf, size);
	return ucddl_enc(&e, &sec_Enc_structure_msg, &s) ? e.len : 0;
}

static size_t encode(const struct sec_frame *f, uint8_t *out, size_t size)
{
	struct ucbor_enc e;

	ucbor_enc_init(&e, out, size);
	return ucddl_enc(&e, &sec_frame_msg, f) ? e.len : 0;
}

size_t secure_protect(struct secure_ctx *c, enum link_policy policy, const uint8_t *msg, size_t len, uint8_t *out,
                      size_t size)
{
	if (policy == LINK_PLAIN) {
		const struct sec_frame f = {
			.type  = UCBOR_BSTR,
			.plain = VIEW(msg, len),
		};

		return encode(&f, out, size);
	}

	if (c->seq > SEQ_MAX || len > 128 - AEAD_TAG)
		return 0;
	if (c->seq >= c->seq_limit) {
		if (!c->store(c->seq + SEQ_STEP))
			return 0;
		c->seq_limit = c->seq + SEQ_STEP;
	}

	// Big endian, without leading zeros
	uint8_t piv[PIV_MAX], piv_len = 0;

	for (int shift = 32; shift >= 0; shift -= 8)
		if (c->seq >> shift != 0 || piv_len != 0 || shift == 0)
			piv[piv_len++] = (uint8_t)(c->seq >> shift);

	struct ucddl_view kid = VIEW(c->sender_id, c->sender_id_len), p = VIEW(piv, piv_len);
	uint8_t           n[AEAD_NONCE], a[48], ct[128];
	size_t            a_len = aad(&kid, &p, a, sizeof(a));

	nonce(c, c->sender_id, c->sender_id_len, piv, piv_len, n);
	if (a_len == 0 || !aead_encrypt(c->sender_key, n, a, a_len, msg, len, ct))
		return 0;
	c->seq++;

	const struct sec_frame f = {
		.type      = UCBOR_ARRAY,
		.protected = { kid, p, VIEW(ct, len + AEAD_TAG) },
	};

	return encode(&f, out, size);
}

static bool replayed(const struct secure_ctx *c, uint64_t seq)
{
	if (seq >= c->replay_top)
		return false;

	uint64_t age = c->replay_top - 1 - seq;

	return age >= 32 || (c->replay_bits >> age & 1);		// too old: refused, as if received
}

static void received(struct secure_ctx *c, uint64_t seq)
{
	if (seq >= c->replay_top) {
		uint64_t shift = seq + 1 - c->replay_top;

		c->replay_bits = shift >= 32 ? 0 : c->replay_bits << shift;
		c->replay_bits |= 1;
		c->replay_top = seq + 1;
	} else {
		c->replay_bits |= 1u << (c->replay_top - 1 - seq);
	}
}

bool secure_unprotect(struct secure_ctx *c, enum link_policy policy, const uint8_t *frame, size_t len, uint8_t *out,
                      size_t size, struct ucddl_view *msg)
{
	struct sec_frame f;
	struct ucbor_dec d;

	ucbor_dec_init(&d, frame, len);
	if (!ucddl_dec(&d, &sec_frame_msg, &f) || !ucbor_dec_done(&d))
		return false;
	if (policy == LINK_PLAIN) {
		*msg = f.plain;
		return f.type == UCBOR_BSTR;
	}
	if (f.type != UCBOR_ARRAY)
		return false;		// a plain frame on a link that must be protected

	const struct sec_protected *p = &f.protected;

	if (p->kid.len != c->recipient_id_len || memcmp(p->kid.p, c->recipient_id, p->kid.len) != 0
		|| (p->piv.len > 1 && p->piv.p[0] == 0))
		return false;

	uint64_t seq = 0;

	for (size_t i = 0; i < p->piv.len; i++)
		seq = seq << 8 | p->piv.p[i];
	if (replayed(c, seq) || p->ciphertext.len - AEAD_TAG > size)
		return false;

	uint8_t n[AEAD_NONCE], a[48];
	size_t  a_len = aad(&p->kid, &p->piv, a, sizeof(a));

	nonce(c, p->kid.p, p->kid.len, p->piv.p, p->piv.len, n);
	if (a_len == 0 || !aead_decrypt(c->recipient_key, n, a, a_len, p->ciphertext.p, p->ciphertext.len, out))
		return false;

	received(c, seq);		// only once it is authentic: a forged frame cannot move the window

	*msg = VIEW(out, p->ciphertext.len - AEAD_TAG);
	return true;
}
