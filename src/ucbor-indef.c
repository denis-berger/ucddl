// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include "ucbor-indef.h"

// -----------------------------------------------------------------------------

#define DEPTH_MAX	16
#define BREAK		0xff

// -----------------------------------------------------------------------------

static void skip_item(struct ucbor_dec *d, uint8_t depth);

// Until the break, which is read. Returns the number of items.
static size_t skip_content(struct ucbor_dec *d, enum ucbor_type type, uint8_t depth)
{
	size_t n = 0;

	for (; ucbor_dec_ok(d); n++) {
		if (d->p < d->end && *d->p == BREAK) {
			d->p++;
			break;
		}

		// Chunks of a string: the same type, with a length
		if (type < UCBOR_ARRAY && (ucbor_dec_type(d) != type || (*d->p & 0x1f) == 0x1f))
			ucbor_dec_fail(d);

		skip_item(d, depth + 1);
	}

	if (type == UCBOR_MAP && n % 2 != 0)
		ucbor_dec_fail(d);

	return n;
}

static void skip_item(struct ucbor_dec *d, uint8_t depth)
{
	enum ucbor_type type = ucbor_dec_type(d);
	size_t n = 0;

	if (depth > DEPTH_MAX) {
		ucbor_dec_fail(d);
		return;
	}

	if (type >= UCBOR_BSTR && type <= UCBOR_MAP && (*d->p & 0x1f) == 0x1f) {
		d->p++;
		skip_content(d, type, depth);
		return;
	}

	if (type == UCBOR_ARRAY) {
		n = ucbor_dec_array(d);
	} else if (type == UCBOR_MAP) {
		n = 2 * ucbor_dec_map(d);
	} else if (type == UCBOR_TAG) {
		ucbor_dec_tag(d);
		n = 1;
	} else {
		const struct ucbor_indef *indef = d->indef;

		// Without content: that of the decoder
		d->indef = NULL;
		ucbor_dec_skip(d);
		d->indef = indef;
	}

	for (; n > 0 && ucbor_dec_ok(d); n--)
		skip_item(d, depth + 1);
}

// -----------------------------------------------------------------------------
// struct ucbor_indef

static void indef_skip(struct ucbor_dec *d)
{
	skip_item(d, 0);
}

// The content is read twice, so that the caller has a count
static size_t indef_count(struct ucbor_dec *d, enum ucbor_type type)
{
	struct ucbor_dec ahead = *d;
	size_t n = 0;

	if (type == UCBOR_ARRAY || type == UCBOR_MAP)
		n = skip_content(&ahead, type, 0);
	else
		ucbor_dec_fail(d);

	if (!ucbor_dec_ok(&ahead))
		ucbor_dec_fail(d);

	d->open++;

	return type == UCBOR_MAP ? n / 2 : n;
}

void ucbor_dec_init_indef(struct ucbor_dec *d, const void *buf, size_t len)
{
	static const struct ucbor_indef indef = {
		.count = indef_count,
		.skip  = indef_skip,
	};

	ucbor_dec_init(d, buf, len);
	d->indef = &indef;
}
