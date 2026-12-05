// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucbor.h"

// -----------------------------------------------------------------------------

#define DEPTH_MAX	16
#define BREAK		0xff

// In the same buffer: out is never after d.p
struct conv {
	struct ucbor_dec d;
	uint8_t         *out;
};

// -----------------------------------------------------------------------------

static void copy_since(struct conv *c, const uint8_t *from)
{
	size_t len = c->d.p - from;

	memmove(c->out, from, len);
	c->out += len;
}

// Until the break. Returns the number of items, or of bytes.
static size_t conv_content(struct conv *c, enum ucbor_type type, uint8_t depth);

static void conv_item(struct conv *c, uint8_t depth)
{
	struct ucbor_dec *d     = &c->d;
	const uint8_t    *start = d->p;
	enum ucbor_type   type  = ucbor_dec_type(d);
	size_t n = 0;

	if (depth > DEPTH_MAX) {
		ucbor_dec_fail(d);
		return;
	}

	if (type >= UCBOR_BSTR && type <= UCBOR_MAP && (*start & 0x1f) == 0x1f) {
		uint8_t  head[9];
		uint8_t *at = c->out++;
		struct ucbor_enc e;

		d->p++;
		n = conv_content(c, type, depth);

		ucbor_enc_init(&e, head, sizeof(head));
		if (type == UCBOR_MAP)
			ucbor_enc_map(&e, n / 2);
		else
			ucbor_enc_array(&e, n);

		head[0] = (head[0] & 0x1f) | type << 5;

		// The place of the first byte and of the break: too short from 256 items
		if (!ucbor_dec_ok(d) || (type == UCBOR_MAP && n % 2 != 0) || e.len - 1 > (size_t)(d->p - c->out)) {
			ucbor_dec_fail(d);
			return;
		}

		memmove(at + e.len, at + 1, c->out - at - 1);
		memcpy(at, head, e.len);
		c->out += e.len - 1;
		return;
	}

	switch (type) {
	case UCBOR_ARRAY:
		n = ucbor_dec_array(d);
		break;

	case UCBOR_MAP:
		n = 2 * ucbor_dec_map(d);
		break;

	case UCBOR_TAG:
		ucbor_dec_tag(d);
		n = 1;
		break;

	default:
		ucbor_dec_skip(d);
		break;
	}

	copy_since(c, start);

	for (; n > 0 && ucbor_dec_ok(d); n--)
		conv_item(c, depth + 1);
}

static size_t conv_content(struct conv *c, enum ucbor_type type, uint8_t depth)
{
	struct ucbor_dec *d = &c->d;
	size_t n = 0;

	while (ucbor_dec_ok(d)) {
		if (d->p < d->end && *d->p == BREAK) {
			d->p++;
			break;
		}

		if (type >= UCBOR_ARRAY) {
			conv_item(c, depth + 1);
			n++;
			continue;
		}

		// Chunks of a string: the same type, with a length
		size_t len;
		const uint8_t *s = type == UCBOR_BSTR ? ucbor_dec_bstr(d, &len) : (const uint8_t *)ucbor_dec_tstr(d, &len);

		if (s != NULL) {
			copy_since(c, s);
			n += len;
		}
	}

	return n;
}

// -----------------------------------------------------------------------------

size_t ucbor_definite(void *buf, size_t len)
{
	struct conv c = { .out = buf };

	ucbor_dec_init(&c.d, buf, len);

	while (ucbor_dec_ok(&c.d) && !ucbor_dec_done(&c.d))
		conv_item(&c, 0);

	return ucbor_dec_ok(&c.d) ? (size_t)(c.out - (uint8_t *)buf) : 0;
}
