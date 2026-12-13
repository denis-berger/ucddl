// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucddl.h"

// -----------------------------------------------------------------------------
// Lists of a map, encoded after the map, one after the other: the key and the array of a list are written with its first
// item, and the count of the map is increased when it is closed, by the first item of another list or at the end. Nothing is
// written for a list without an item: the entry is absent.

// After the map, which starts at map. ok: it is encoded, otherwise nothing is added
bool ucddl_list_begin(struct ucddl_list *l, size_t map, bool ok)
{
	*l = (struct ucddl_list) { .map = map, .ok = ok };

	return ok;
}

// -----------------------------------------------------------------------------
// One more entry. The map has 32 entries at most: its count fits in 1 byte, or 2 from 24

static bool map_more(struct ucbor_enc *e, size_t map)
{
	uint8_t *b    = e->buf + map;
	uint8_t  info = b[0] & 0x1f;

	if (info < 23) {
		b[0]++;
	} else if (info == 23) {
		if (e->len >= e->size)
			return false;

		memmove(b + 2, b + 1, e->len - map - 1);

		b[0] = (b[0] & 0xe0) | 24;
		b[1] = 24;

		e->len++;
	} else if (info == 24 && b[1] < UINT8_MAX) {
		b[1]++;
	} else {
		return false;
	}

	return true;
}

// -----------------------------------------------------------------------------
// The open list, if it has items: its count and that of the map

static bool list_close(struct ucbor_enc *e, struct ucddl_list *l)
{
	if (l->n == 0)
		return true;

	ucbor_enc_close(e, l->at, l->n);

	l->done |= 1u << (l->open - 1);
	l->n     = 0;

	return map_more(e, l->map);
}

// -----------------------------------------------------------------------------
// Before an item of list (0..7), with key the encoded key of the list. false: not added, a list closed before or no room

bool ucddl_list_add(struct ucbor_enc *e, struct ucddl_list *l, uint8_t list, const uint8_t *key, size_t len)
{
	if (!l->ok || !ucbor_enc_ok(e) || l->done & (1u << list))
		return false;

	if (l->open != list + 1) {
		if (!list_close(e, l))
			return l->ok = false;

		l->open = list + 1;
	}

	l->item = e->len;

	if (l->n == 0) {
		ucbor_enc_raw(e, key, len);
		l->at = ucbor_enc_open(e, UCBOR_ARRAY);
	}

	return true;
}

// -----------------------------------------------------------------------------
// After an item: ok, the encoder of the item accepted it

bool ucddl_list_added(struct ucbor_enc *e, struct ucddl_list *l, bool ok)
{
	if (ok && ucbor_enc_ok(e) && l->n < UINT8_MAX) {
		l->n++;
		return true;
	}

	ucbor_enc_rewind(e, l->item);

	return false;
}

// -----------------------------------------------------------------------------

bool ucddl_list_end(struct ucbor_enc *e, struct ucddl_list *l)
{
	return l->ok && ucbor_enc_ok(e) && list_close(e, l);
}

// -----------------------------------------------------------------------------
// Lists decoded item by item: the iterator of the generated _next()

bool ucddl_iter_open(struct ucddl_iter *it, struct ucbor_dec *d, const struct ucddl_view *view, size_t min, size_t max)
{
	struct ucbor_dec sub = *d;
	size_t           n;

	it->p = it->end = view->p;
	it->left        = 0;

	if (view->p == NULL)
		return ucbor_dec_ok(d);

	sub.p    = view->p;
	sub.end  = view->p + view->len;
	sub.open = 0;

	n = ucbor_dec_array(&sub);
	if (sub.open > d->open)
		sub.end--;		// the break of an indefinite length

	it->p    = sub.p;
	it->end  = sub.end;
	it->left = n;

	if (!ucbor_dec_ok(&sub) || n < min || n > max)
		ucbor_dec_fail(d);

	return ucbor_dec_ok(d);
}

bool ucddl_iter_end(struct ucbor_dec *d, const struct ucddl_iter *it, uint8_t n)
{
	for (; n > 0; n--, it++)
		if (it->left > 0 || it->p != it->end)
			ucbor_dec_fail(d);

	return ucbor_dec_ok(d);
}
