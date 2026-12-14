// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucbor-indef.h"

// -----------------------------------------------------------------------------
// Heads

static inline size_t bytes_left(const struct ucbor_dec *d) { return d->end - d->p; }

static uint64_t fail(struct ucbor_dec *d)
{
	d->err = true;

	return 0;
}

// First byte and argument. Strings and containers: checks that the content can fit in the bytes left.
static uint64_t get_head(struct ucbor_dec *d, enum ucbor_type *major)
{
	*major = UCBOR_ERR;

	if (d->err || d->p == d->end)
		return fail(d);

	uint8_t  type = *d->p >> 5;
	uint8_t  info = *d->p & 0x1f;
	uint64_t v    = info;

	d->p++;

	if (info >= 24) {
		// 28 to 30: reserved, 31: indefinite length
		if (info > 27 && (info < 31 || d->indef == NULL))
			return fail(d);

		if (info == 31) {
			v = d->indef->count(d, type);
			if (d->err)
				return 0;
		} else {
			size_t n = (size_t)1 << (info - 24);
			if (n > bytes_left(d))
				return fail(d);

			v = 0;
			while (n--)
				v = v << 8 | *d->p++;
		}
	}

	bool bad = false;

	switch (type) {
	case UCBOR_BSTR:
	case UCBOR_TSTR:
	case UCBOR_ARRAY:
		bad = v > bytes_left(d);
		break;

	case UCBOR_MAP:
		bad = v > bytes_left(d) / 2;
		break;

	case UCBOR_SIMPLE:
		// Simple values below 32 only have the 1-byte form
		bad = info == 24 && v < 32;
		break;
	}

	if (bad)
		return fail(d);

	*major = type;

	return v;
}

uint64_t ucbor_dec_get(struct ucbor_dec *d, enum ucbor_type type)
{
	enum ucbor_type major;
	uint64_t v = get_head(d, &major);

	return major == type ? v : fail(d);
}

// -----------------------------------------------------------------------------
// Items

void ucbor_dec_init(struct ucbor_dec *d, const void *buf, size_t len)
{
	d->p     = buf;
	d->end   = d->p + len;
	d->indef = NULL;
	d->open  = 0;
	d->err   = false;

	ucbor_dec_mem(d, NULL, 0, 0);
}

enum ucbor_type ucbor_dec_type(const struct ucbor_dec *d)
{
	if (d->err)
		return UCBOR_ERR;

	if (d->p == d->end)
		return UCBOR_END;

	uint8_t b = *d->p;

	if (b >> 5 != UCBOR_SIMPLE)
		return b >> 5;

	switch (b & 0x1f) {
	case 20:
	case 21:
		return UCBOR_BOOL;

	case 22:
		return UCBOR_NULL;

	case 25:
	case 26:
	case 27:
		return UCBOR_FLOAT;

	default:
		return UCBOR_SIMPLE;
	}
}

// -----------------------------------------------------------------------------
// Values

uint32_t ucbor_dec_u32(struct ucbor_dec *d, uint32_t max)
{
	uint64_t v = ucbor_dec_get(d, UCBOR_UINT);

	return v <= max ? v : fail(d);
}

int64_t ucbor_dec_i64(struct ucbor_dec *d, int64_t min, int64_t max)
{
	enum ucbor_type major;
	uint64_t v = get_head(d, &major);

	if ((major != UCBOR_UINT && major != UCBOR_NINT) || v > INT64_MAX)
		return fail(d);

	int64_t i = major == UCBOR_NINT ? -1 - (int64_t)v : (int64_t)v;

	return i >= min && i <= max ? i : (int64_t)fail(d);
}

// In 32 bits: no 64-bit compares on a 32-bit CPU
int32_t ucbor_dec_i32(struct ucbor_dec *d, int32_t min, int32_t max)
{
	enum ucbor_type major;
	uint64_t v = get_head(d, &major);

	if ((major != UCBOR_UINT && major != UCBOR_NINT) || v > INT32_MAX)
		return fail(d);

	int32_t i = major == UCBOR_NINT ? -1 - (int32_t)v : (int32_t)v;

	return i >= min && i <= max ? i : (int32_t)fail(d);
}

bool ucbor_dec_bool(struct ucbor_dec *d)
{
	if (ucbor_dec_type(d) != UCBOR_BOOL)
		return fail(d);

	return *d->p++ & 1;
}

void ucbor_dec_null(struct ucbor_dec *d)
{
	if (ucbor_dec_type(d) != UCBOR_NULL)
		fail(d);
	else
		d->p++;
}

// -----------------------------------------------------------------------------
// Strings

static const uint8_t *get_str(struct ucbor_dec *d, enum ucbor_type type, size_t *len)
{
	*len = ucbor_dec_get(d, type);

	if (d->err)
		return NULL;

	const uint8_t *s = d->p;

	d->p += *len;

	return s;
}

const uint8_t *ucbor_dec_bstr(struct ucbor_dec *d, size_t *len)
{
	return get_str(d, UCBOR_BSTR, len);
}

const char *ucbor_dec_tstr(struct ucbor_dec *d, size_t *len)
{
	return (const char *)get_str(d, UCBOR_TSTR, len);
}

// -----------------------------------------------------------------------------
// Arrays and maps

// Can be the break of the array around, if this one has a definite length. It is then not there any more for the
// one around: the breaks were checked by count().
void ucbor_dec_close(struct ucbor_dec *d)
{
	if (d->open > 0 && d->p < d->end && *d->p == 0xff) {
		d->p++;
		d->open--;
	}
}

void ucbor_dec_skip(struct ucbor_dec *d)
{
	size_t items = 1;

	if (d->indef != NULL) {
		d->indef->skip(d);
		return;
	}

	while (items > 0) {
		enum ucbor_type major;
		uint64_t v = get_head(d, &major);

		items--;

		switch (major) {
		case UCBOR_ERR:
			return;

		case UCBOR_BSTR:
		case UCBOR_TSTR:
			d->p += v;
			break;

		case UCBOR_ARRAY:
			items += v;
			break;

		case UCBOR_MAP:
			items += 2 * v;
			break;

		case UCBOR_TAG:
			items++;
			break;

		default:
			break;
		}

		// At least 1 byte per item. Also keeps the count from overflowing.
		if (items > bytes_left(d)) {
			fail(d);
			return;
		}
	}
}

// -----------------------------------------------------------------------------
// Keys

uint32_t ucbor_dec_key(struct ucbor_dec *d, uint32_t *seen, uint32_t known)
{
	uint32_t k = UINT32_MAX;

	if (ucbor_dec_type(d) != UCBOR_UINT) {
		ucbor_dec_skip(d);
	} else {
		uint64_t v = ucbor_dec_u64(d);

		if (v < k)
			k = (uint32_t)v;
	}

	if (k < 32) {
		uint32_t bit = (uint32_t)1 << k & known;

		if (*seen & bit)
			ucbor_dec_fail(d);
		*seen |= bit;
	}

	return k;
}

int32_t ucbor_dec_ikey(struct ucbor_dec *d, uint32_t *seen, uint32_t known, int32_t base)
{
	enum ucbor_type type = ucbor_dec_type(d);
	int32_t         k    = INT32_MIN;

	if (type != UCBOR_UINT && type != UCBOR_NINT) {
		ucbor_dec_skip(d);
	} else {
		uint64_t v = get_head(d, &type);

		if (v <= INT32_MAX)
			k = type == UCBOR_NINT ? -1 - (int32_t)v : (int32_t)v;
	}

	uint32_t i = (uint32_t)k - (uint32_t)base;

	if (i < 32) {
		uint32_t bit = (uint32_t)1 << i & known;

		if (*seen & bit)
			ucbor_dec_fail(d);
		*seen |= bit;
	}

	return k;
}

void ucbor_dec_fixed(struct ucbor_dec *d, const void *item, size_t len)
{
	const uint8_t *p = d->p, *b = item;

	ucbor_dec_skip(d);
	if (d->err)
		return;
	if ((size_t)(d->p - p) != len) {
		fail(d);
		return;
	}

	// Without memcmp(): it is not always linked
	while (len-- > 0) {
		if (*p++ != *b++) {
			fail(d);
			return;
		}
	}
}

bool ucbor_dec_same(const struct ucbor_dec *d, const void *item, size_t len)
{
	struct ucbor_dec a = *d, b;
	enum ucbor_type  type_a, type_b;

	ucbor_dec_init(&b, item, len);

	uint64_t va = get_head(&a, &type_a);
	uint64_t vb = get_head(&b, &type_b);

	if (a.err || b.err || type_a != type_b || va != vb)
		return false;

	if (type_a != UCBOR_BSTR && type_a != UCBOR_TSTR)
		return true;

	// Without memcmp(): it is not always linked
	while (va > 0 && *a.p == *b.p) {
		a.p++;
		b.p++;
		va--;
	}

	return va == 0;
}
