// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucddl.h"

// -----------------------------------------------------------------------------
// Fields

static const struct ucddl_field *field_by_key(const struct ucddl_msg *m, uint64_t key)
{
	for (uint8_t i = 0; i < m->n; i++) {
		if (m->fields[i].key == key)
			return &m->fields[i];
	}

	return NULL;
}

static void dec_kind(struct ucbor_dec *d, const struct ucddl_msg *m, uint8_t kind, const struct ucddl_field *f,
					 uint8_t *s)
{
	ucddl_dec_fn *fn = m->t->dec[kind];

	if (fn != NULL)
		fn(d, m, f, s);
	else
		ucbor_dec_fail(d);
}

static void dec_field(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint8_t *s)
{
	if ((f->kind & UCDDL_F_GROUP) == UCDDL_F_NULL && ucbor_dec_type(d) == UCBOR_NULL) {
		ucbor_dec_null(d);
		return;
	}

	if (f->has < UCDDL_HAS_PTR)
		s[f->has] = true;

	dec_kind(d, m, f->kind & UCDDL_K_MASK, f, s);
}

// -----------------------------------------------------------------------------
// Messages

// Fields that were not in the message. Inline: no cost for dec_msg() if the keys handler is not linked.
static inline __attribute__((always_inline)) void dec_absent(struct ucbor_dec *d, const struct ucddl_msg *m,
															 uint8_t *s, uint32_t seen)
{
	for (uint8_t i = 0; i < m->n; i++) {
		const struct ucddl_field *f = &m->fields[i];

		if (seen >> i & 1)
			continue;

		if (!(f->kind & UCDDL_F_OPT) || ((f->kind & UCDDL_F_NULL) && s[f->has])) {
			ucbor_dec_fail(d);
		} else if ((f->kind & UCDDL_F_DEF) && f->has == UCDDL_NO_HAS) {
			int64_t v = m->t->lim[f->aux + 2];		// the field can have 64 bits

			memcpy(s + f->offset, &v, f->size);
		}
	}
}

static void dec_msg(struct ucbor_dec *d, const struct ucddl_msg *m, uint8_t *s)
{
	memset(s, 0, m->size);
	dec_kind(d, m, m->form - UCDDL_MSG_FN, NULL, s);
}

// A map or an array of fields. Inline: each handler only has its own code.
static inline __attribute__((always_inline)) void dec_fields(struct ucbor_dec *d, const struct ucddl_msg *m,
															 uint8_t *s, bool map)
{
	const struct ucddl_field *f;
	uint32_t seen = 0;
	size_t  n    = map ? ucbor_dec_map(d) : ucbor_dec_array(d);
	uint8_t next = 0;

	while (n > 0 && ucbor_dec_ok(d)) {
		n--;

		if (!map)
			f = next < m->n ? &m->fields[next++] : NULL;
		else if (ucbor_dec_type(d) == UCBOR_UINT)
			f = field_by_key(m, ucbor_dec_u64(d));
		else {
			ucbor_dec_skip(d);
			f = NULL;
		}

		if (f == NULL) {
			ucbor_dec_skip(d);
			continue;
		}

		if (!map) {
			if (n < f->key) {
				ucbor_dec_fail(d);
				return;
			}
			n -= f->key;
		}

		uint32_t bit = (uint32_t)1 << (f - m->fields);

		// The same key twice
		if (seen & bit) {
			ucbor_dec_fail(d);
			return;
		}

		seen |= bit;
		dec_field(d, m, f, s);
	}

	ucbor_dec_close(d);
	dec_absent(d, m, s, seen);
}

// -----------------------------------------------------------------------------

bool ucddl_dec(struct ucbor_dec *d, const struct ucddl_msg *m, void *s)
{
	if (m->t->dec != NULL)
		dec_msg(d, m, s);
	else
		ucbor_dec_fail(d);

	return ucbor_dec_ok(d);
}

// -----------------------------------------------------------------------------
// Handlers: forms of a message

#define HANDLER(name) \
	void ucddl_dec_##name(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint8_t *s)

HANDLER(map)
{
	dec_fields(d, m, s, true);
}

HANDLER(array)
{
	dec_fields(d, m, s, false);
}

static __attribute__((noinline)) void dec_both(struct ucbor_dec *d, const struct ucddl_msg *m, uint8_t *s, bool map)
{
	dec_fields(d, m, s, map);
}

HANDLER(maps)
{
	dec_both(d, m, s, true);
}

HANDLER(arrays)
{
	dec_both(d, m, s, false);
}

// -----------------------------------------------------------------------------
// Handlers: values

// Unsigned values and lengths
static void check_lim(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint64_t v)
{
	if (!ucddl_in_limits(m, f, v))
		ucbor_dec_fail(d);
}

HANDLER(uint)
{
	uint64_t v = ucbor_dec_u64(d);

	// Without a shift of 64 bits: a call on a 32-bit CPU
	uint32_t high = v >> 32, low = (uint32_t)v;

	if (f->size < sizeof(v) && (high != 0 || (f->size < 4 && low >> (8 * f->size) != 0)))
		ucbor_dec_fail(d);

	check_lim(d, m, f, v);

	// Little endian only
	memcpy(s + f->offset, &v, f->size);
}

HANDLER(int)
{
	const int32_t *lim = &m->t->lim[f->aux];
	int32_t v = (int32_t)ucbor_dec_i64(d, lim[0], lim[1]);

	memcpy(s + f->offset, &v, f->size);
}

HANDLER(bool)
{
	bool v = ucbor_dec_bool(d);

	check_lim(d, m, f, v);
	s[f->offset] = v;
}

HANDLER(int64)
{
	const int32_t *lim = &m->t->lim[f->aux];
	int64_t v = ucbor_dec_i64(d, ucddl_lim64(lim), ucddl_lim64(lim + 3));

	memcpy(s + f->offset, &v, sizeof(v));
}

HANDLER(enum)
{
	const int32_t *lim = &m->t->lim[f->aux];
	int32_t v = (int32_t)ucbor_dec_i64(d, lim[0], lim[1]);
	int32_t i = lim[3];

	while (i > 0 && lim[3 + i] != v)
		i--;

	if (i == 0)
		ucbor_dec_fail(d);

	memcpy(s + f->offset, &v, f->size);
}

HANDLER(mask)
{
	uint64_t v = ucbor_dec_u64(d);

	if ((v & ~(uint64_t)ucddl_lim64(&m->t->lim[f->aux])) != 0)
		ucbor_dec_fail(d);

	memcpy(s + f->offset, &v, f->size);
}

// Only the shortest form is accepted
HANDLER(fixed)
{
	const uint8_t *p = d->p;

	ucbor_dec_skip(d);

	if (!ucbor_dec_ok(d) || d->p - p != f->size || memcmp(p, &m->t->lim[f->aux], f->size) != 0)
		ucbor_dec_fail(d);
}

// -----------------------------------------------------------------------------
// Handlers: strings

HANDLER(bytes)
{
	size_t len;
	const uint8_t *b = ucbor_dec_bstr(d, &len);

	if (b != NULL && len == f->size)
		memcpy(s + f->offset, b, len);
	else
		ucbor_dec_fail(d);
}

HANDLER(bstr)
{
	struct ucddl_view *view = (void *)(s + f->offset);

	view->p = ucbor_dec_bstr(d, &view->len);
	check_lim(d, m, f, view->len);
}

HANDLER(tstr)
{
	struct ucddl_view *view = (void *)(s + f->offset);

	view->p = (const uint8_t *)ucbor_dec_tstr(d, &view->len);
	check_lim(d, m, f, view->len);
}

HANDLER(raw)
{
	struct ucddl_view *view = (void *)(s + f->offset);

	view->p = d->p;
	ucbor_dec_skip(d);
	view->len = d->p - view->p;
}

// -----------------------------------------------------------------------------
// Handlers: structures

HANDLER(msg)
{
	dec_msg(d, m->t->sub[f->aux], s + f->offset);
}

// What is dropped after an error, for example the first try of a choice, gives its memory back: mem is in the
// copy of d
HANDLER(ptr)
{
	const struct ucddl_msg *sub = m->t->sub[f->aux];
	size_t pad = -(uintptr_t)d->mem & 7;

	if (d->depth == 0 || (size_t)(d->mem_end - d->mem) < pad + sub->size) {
		ucbor_dec_fail(d);
		return;
	}

	uint8_t *p = d->mem + pad;

	memcpy(s + f->offset, &p, sizeof(p));
	d->mem = p + sub->size;

	d->depth--;
	dec_msg(d, sub, p);
	d->depth++;
}

// -----------------------------------------------------------------------------
// Handlers: lists

static void dec_items(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint8_t *s,
					  size_t n)
{
	const struct ucddl_msg *item = m->t->sub[f->aux];
	uint8_t *p = s + f->offset;

	if (n < item->fields->key || n > item->n) {
		ucbor_dec_fail(d);
		n = 0;
	}

	s[f->has] = n;

	for (; n > 0 && ucbor_dec_ok(d); n--, p += item->size) {
		dec_field(d, item, item->fields, p);
		if (item->form == UCDDL_MSG_PAIR)
			dec_field(d, item, item->fields + 1, p);
	}

	ucbor_dec_close(d);
}

HANDLER(list)
{
	bool pair = m->t->sub[f->aux]->form == UCDDL_MSG_PAIR;

	dec_items(d, m, f, s, pair ? ucbor_dec_map(d) : ucbor_dec_array(d));
}

HANDLER(tail)
{
	const struct ucddl_field *last = m->fields + m->n - 1;
	size_t n = ucbor_dec_array(d);

	for (f = m->fields; f < last; f++) {
		if (n <= f->key) {
			ucbor_dec_fail(d);
			return;
		}
		n -= 1 + f->key;
		dec_field(d, m, f, s);
	}

	dec_items(d, m, last, s, n);
}

// -----------------------------------------------------------------------------
// Handlers: groups

// Is there an item for an optional field, after those that the next fields need?
static bool has_room(const struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f)
{
	struct ucbor_dec next = *d;
	uint16_t need = 0;

	while (++f < m->fields + m->n) {
		if (!(f->kind & UCDDL_F_OPT))
			need += (uint8_t)(f->key + 1);
	}

	for (; need > 0 && ucbor_dec_ok(&next); need--)
		ucbor_dec_skip(&next);

	return ucbor_dec_ok(&next) && next.p < next.end;
}

// false: nothing is read
static bool try_field(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint8_t *s)
{
	struct ucbor_dec start = *d;

	dec_field(d, m, f, s);
	if (ucbor_dec_ok(d))
		return true;

	*d = start;

	return false;
}

HANDLER(repeat)
{
	const struct ucddl_msg *item = m->t->sub[f->aux];
	uint8_t *p = s + f->offset;
	uint8_t  n = 0;

	while (n < item->n && d->p < d->end && ucbor_dec_ok(d) && try_field(d, item, item->fields, p)) {
		p += item->size;
		n++;
	}

	if (n < item->fields->key)
		ucbor_dec_fail(d);

	s[f->has] = n;
}

HANDLER(group)
{
	uint32_t seen = 0;

	for (uint8_t i = 0; i < m->n; i++) {
		f = &m->fields[i];

		bool group = (f->kind & UCDDL_F_GROUP) == UCDDL_F_GROUP;

		if (!(f->kind & UCDDL_F_OPT) || (group && s[f->has])) {
			dec_field(d, m, f, s);
		} else {
			// The first field of an optional group decides for the others
			if ((group && i > 0 && f[-1].has == f->has) || !has_room(d, m, f))
				continue;

			if (!try_field(d, m, f, s)) {
				if (f->has < UCDDL_HAS_PTR)
					s[f->has] = 0;
				else if (f->has == UCDDL_HAS_PTR)
					memset(s + f->offset, 0, sizeof(void *));
				continue;
			}
		}

		seen |= (uint32_t)1 << i;
	}

	dec_absent(d, m, s, seen);
}

HANDLER(seq)
{
	struct ucbor_dec items = *d;

	ucbor_dec_skip(d);
	if (!ucbor_dec_ok(d))
		return;

	items.end = d->p;

	ucbor_dec_array(&items);
	if (items.open > d->open)
		items.end--;		// break

	ucddl_dec_group(&items, m, f, s);
	d->mem = items.mem;

	if (!ucbor_dec_done(&items))
		ucbor_dec_fail(d);
}

// -----------------------------------------------------------------------------
// Handlers: maps with other keys

// Index of the field, or n
static uint8_t key_index(const struct ucbor_dec *d, const struct ucddl_msg *m)
{
	const uint8_t *key = (const uint8_t *)&m->t->lim[m->fields[m->n].aux];
	uint8_t i = 0;

	while (i < m->n && !ucbor_dec_same(d, key, m->fields[i].key))
		key += m->fields[i++].key;

	return i;
}

HANDLER(keys)
{
	uint32_t seen = 0;

	for (size_t n = ucbor_dec_map(d); n > 0 && ucbor_dec_ok(d); n--) {
		uint8_t i = key_index(d, m);

		ucbor_dec_skip(d);

		if (i == m->n) {
			ucbor_dec_skip(d);
			continue;
		}

		// The same key twice
		if (seen >> i & 1) {
			ucbor_dec_fail(d);
			return;
		}

		seen |= (uint32_t)1 << i;
		dec_field(d, m, &m->fields[i], s);
	}

	ucbor_dec_close(d);
	dec_absent(d, m, s, seen);
}

// false: the key does not fit in any list. A value that does not fit is an error.
static bool other_entry(struct ucbor_dec *d, const struct ucddl_msg *m, uint8_t *s)
{
	bool full = false;

	for (const struct ucddl_field *f = m->fields; f < m->fields + m->n; f++) {
		const struct ucddl_msg *item = m->t->sub[f->aux];
		uint8_t *p = s + f->offset + s[f->has] * item->size;

		if (s[f->has] == item->n) {
			// No place to try the key: it only needs the right type to be refused, if no other list takes it
			full |= item->fields[1].key >> ucbor_dec_type(d) & 1;
			continue;
		}

		if (try_field(d, item, item->fields, p)) {
			dec_field(d, item, item->fields + 1, p);
			s[f->has]++;
			return true;
		}
	}

	if (full)
		ucbor_dec_fail(d);

	return false;
}

// The message is read twice: the known keys, then the others
HANDLER(open)
{
	const struct ucddl_msg *known = m->t->sub[m->fields[m->n].aux];
	struct ucbor_dec again = *d;

	dec_msg(d, known, s);
	if (!ucbor_dec_ok(d))
		return;

	again.mem = d->mem;

	for (size_t n = ucbor_dec_map(&again); n > 0 && ucbor_dec_ok(&again); n--) {
		if (key_index(&again, known) < known->n || !other_entry(&again, m, s)) {
			ucbor_dec_skip(&again);
			ucbor_dec_skip(&again);
		}
	}

	for (f = m->fields; f < m->fields + m->n; f++) {
		if (s[f->has] < m->t->sub[f->aux]->fields->key)
			ucbor_dec_fail(d);
	}

	d->mem = again.mem;
	if (!ucbor_dec_ok(&again))
		ucbor_dec_fail(d);
}

// -----------------------------------------------------------------------------
// Handlers: arrays of numbers

HANDLER(bits)
{
	const int32_t *lim = &m->t->lim[f->aux];
	uint64_t bits = 0;
	size_t   n    = ucbor_dec_array(d);

	if (n < (uint32_t)lim[3] || n > (uint32_t)lim[4])
		ucbor_dec_fail(d);

	for (; n > 0 && ucbor_dec_ok(d); n--) {
		uint32_t v = ucbor_dec_u32(d, lim[1]);			// 63 at most

		check_lim(d, m, f, v);
		bits |= (uint64_t)1 << v;
	}

	ucbor_dec_close(d);

	memcpy(s + f->offset, &bits, f->size);
}

HANDLER(typed)
{
	const int32_t *lim = &m->t->lim[f->aux];
	uint8_t shift = ucddl_typed_shift(lim[4]);
	size_t  len;

	if (ucbor_dec_tag(d) != (uint32_t)lim[4])
		ucbor_dec_fail(d);

	const uint8_t *b = ucbor_dec_bstr(d, &len);
	size_t n = len >> shift;

	check_lim(d, m, f, n);

	if (!ucbor_dec_ok(d) || n << shift != len) {
		ucbor_dec_fail(d);
		return;
	}

	// Not aligned in the buffer
	memcpy(s + lim[3], b, len);
	memcpy(s + f->offset, &n, f->size);
}

// -----------------------------------------------------------------------------
// Handlers: an item inside another one

HANDLER(wrap)
{
	const struct ucddl_msg *sub = m->t->sub[f->aux];

	dec_kind(d, sub, sub->form - UCDDL_MSG_FN, NULL, s);
}

HANDLER(tag)
{
	f = m->fields;

	if (ucbor_dec_tag(d) != (f[1].offset | (uint32_t)f[1].aux << 16))
		ucbor_dec_fail(d);

	dec_field(d, m, f, s);
}

HANDLER(ne)
{
	f = m->fields;

	if (ucbor_dec_same(d, &m->t->lim[f[1].aux], f[1].size))
		ucbor_dec_fail(d);

	dec_field(d, m, f, s);
}

HANDLER(inner)
{
	dec_field(d, m, m->fields, s);
}

HANDLER(some)
{
	struct ucbor_dec start = *d;

	if (ucbor_dec_map(&start) == 0)
		ucbor_dec_fail(d);

	dec_msg(d, m->t->sub[m->fields->aux], s);
}

HANDLER(soft)
{
	struct ucbor_dec item = *d;

	ucbor_dec_skip(d);
	if (!ucbor_dec_ok(d))
		return;

	item.end = d->p;
	dec_field(&item, m, m->fields, s);

	if (ucbor_dec_ok(&item)) {
		d->mem = item.mem;
	} else {
		memset(s + m->fields->offset, 0, m->fields[1].offset);
		s[m->fields->has] = UCDDL_REFUSED;
	}
}

HANDLER(cbor)
{
	size_t len;
	const uint8_t *b = ucbor_dec_bstr(d, &len);

	if (b == NULL)
		return;

	struct ucbor_dec item = *d;

	item.p    = b;
	item.end  = b + len;
	item.open = 0;
	dec_field(&item, m, m->fields, s);
	d->mem = item.mem;

	if (!ucbor_dec_done(&item))
		ucbor_dec_fail(d);
}

// -----------------------------------------------------------------------------
// Handlers: choices

HANDLER(choice)
{
	s[0] = ucbor_dec_type(d);
	f    = field_by_key(m, s[0]);

	if (f == NULL)
		ucbor_dec_fail(d);
	else
		dec_field(d, m, f, s);
}

HANDLER(first)
{
	struct ucbor_dec start = *d;

	// Nothing of a try that failed is left
	for (f = m->fields; f < m->fields + m->n; f++) {
		*d = start;
		memset(s, 0, m->size);
		s[0] = f->key;
		dec_field(d, m, f, s);

		if (ucbor_dec_ok(d))
			return;
	}
}

// Wrong content: the rest of the message can still be used, for example to refuse a command by its id
HANDLER(select)
{
	f = field_by_key(m, ucbor_dec_u64(d));

	struct ucbor_dec item = *d;

	ucbor_dec_skip(d);

	if (!ucbor_dec_ok(d))
		return;

	item.end = d->p;

	if (f != NULL) {
		s[0] = f->key;
		dec_field(&item, m, f, s);

		if (ucbor_dec_ok(&item)) {
			d->mem = item.mem;
			return;
		}
	}

	memset(s, 0, m->size);
	s[0] = UCDDL_UNKNOWN;
}
