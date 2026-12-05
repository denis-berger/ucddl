// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucbor.h"

// -----------------------------------------------------------------------------

#define OPEN_HDR	2

// -----------------------------------------------------------------------------

void ucbor_enc_raw(struct ucbor_enc *e, const void *data, size_t len)
{
	if (len > 0 && e->len <= e->size && len <= e->size - e->len)
		memcpy(e->buf + e->len, data, len);

	// Also past the end: gives the length needed
	e->len += len;
}

void ucbor_enc_head(struct ucbor_enc *e, enum ucbor_type major, uint64_t v)
{
	uint8_t b[9];
	uint8_t n = 0;		// bytes of v
	uint8_t info;

	if (v < 24) {
		info = v;
	} else if (v <= 0xff) {
		info = 24;
		n = 1;
	} else if (v <= 0xffff) {
		info = 25;
		n = 2;
	} else if (v <= 0xffffffff) {
		info = 26;
		n = 4;
	} else {
		info = 27;
		n = 8;
	}

	b[0] = major << 5 | info;

	for (uint8_t i = n; i > 0; i--) {
		b[i] = v;
		v >>= 8;
	}

	ucbor_enc_raw(e, b, 1 + n);
}

void ucbor_enc_init(struct ucbor_enc *e, void *buf, size_t size)
{
	e->buf  = buf;
	e->size = size;
	e->len  = 0;
}

// -----------------------------------------------------------------------------

void ucbor_enc_int(struct ucbor_enc *e, int64_t v)
{
	// ~v is -1 - v
	if (v < 0)
		ucbor_enc_head(e, UCBOR_NINT, ~(uint64_t)v);
	else
		ucbor_enc_head(e, UCBOR_UINT, v);
}

void ucbor_enc_bstr(struct ucbor_enc *e, const void *data, size_t len)
{
	ucbor_enc_head(e, UCBOR_BSTR, len);
	ucbor_enc_raw(e, data, len);
}

void ucbor_enc_tstr_n(struct ucbor_enc *e, const char *s, size_t len)
{
	ucbor_enc_head(e, UCBOR_TSTR, len);
	ucbor_enc_raw(e, s, len);
}

void ucbor_enc_tstr(struct ucbor_enc *e, const char *s)
{
	ucbor_enc_tstr_n(e, s, strlen(s));
}

void ucbor_enc_byte(struct ucbor_enc *e, uint8_t b)
{
	ucbor_enc_raw(e, &b, 1);
}

// -----------------------------------------------------------------------------

void ucbor_enc_indef(struct ucbor_enc *e, enum ucbor_type type)
{
	uint8_t b = type << 5 | 0x1f;

	ucbor_enc_raw(e, &b, 1);
}

void ucbor_enc_break(struct ucbor_enc *e)
{
	static const uint8_t b = 0xff;

	ucbor_enc_raw(e, &b, 1);
}

// -----------------------------------------------------------------------------

size_t ucbor_enc_open(struct ucbor_enc *e, enum ucbor_type type)
{
	uint8_t b[OPEN_HDR] = { type << 5 | 24, 0 };
	size_t  at = e->len;

	ucbor_enc_raw(e, b, sizeof(b));

	return at;
}

void ucbor_enc_close(struct ucbor_enc *e, size_t at, uint8_t n)
{
	// Must stay too long if it did not fit: the content is not complete
	if (!ucbor_enc_ok(e))
		return;

	uint8_t *b = e->buf + at;

	if (n >= 24) {
		b[1] = n;
		return;
	}

	// Shortest form, 1 byte
	b[0] = (b[0] & 0xe0) | n;
	memmove(b + 1, b + OPEN_HDR, e->len - at - OPEN_HDR);
	e->len--;
}
