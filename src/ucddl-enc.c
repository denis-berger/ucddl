// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucddl.h"

// UCDDL_LEAN: the encoder does not check the limits of the values and of the lengths, as ucddl.py --lean: the
// caller gives values in their limits. The checks that keep it in the structure stay, and those of the enums and
// the bits.
#ifdef UCDDL_LEAN
#define VALID(x)	((void)(x), true)
#else
#define VALID(x)	(x)
#endif

// -----------------------------------------------------------------------------
// Fields

// false: absent or null
static bool has_value(const struct ucddl_msg *m, const struct ucddl_field *f, const uint8_t *s)
{
	if (f->has == UCDDL_HAS_PTR)
		return *(const void *const *)(s + f->offset) != NULL;

	// Flag, or count of a list
	if (f->has != UCDDL_NO_HAS)
		return s[f->has] != 0;

	if (!(f->kind & UCDDL_F_DEF))
		return true;

	// Little endian only
	int64_t v = m->t->lim[f->aux + 2];

	// Without memcmp(): it is not always linked
	const uint8_t *a = s + f->offset, *b = (const uint8_t *)&v;

	for (uint8_t i = 0; i < f->size; i++) {
		if (a[i] != b[i])
			return true;
	}

	return false;
}

// Required and without a value: enc_field() writes null or an empty list, or fails
static inline __attribute__((always_inline)) bool written(const struct ucddl_msg *m, const struct ucddl_field *f,
														  const uint8_t *s)
{
	return !(f->kind & UCDDL_F_OPT) || has_value(m, f, s);
}

static bool enc_kind(struct ucbor_enc *e, const struct ucddl_msg *m, uint8_t kind, const struct ucddl_field *f,
					 const uint8_t *s)
{
	ucddl_enc_fn *fn = m->t->enc[kind];

	return fn != NULL && fn(e, m, f, s);
}

static bool enc_field(struct ucbor_enc *e, const struct ucddl_msg *m, const struct ucddl_field *f,
					  const uint8_t *s)
{
	// A default value is only left out if the field is optional
	if (!(f->kind & UCDDL_F_DEF) && !has_value(m, f, s)) {
		ucbor_enc_null(e);
		return (f->kind & UCDDL_F_GROUP) == UCDDL_F_NULL;
	}

	return enc_kind(e, m, f->kind & UCDDL_K_MASK, f, s);
}

// -----------------------------------------------------------------------------
// Messages

static bool enc_msg(struct ucbor_enc *e, const struct ucddl_msg *m, const uint8_t *s)
{
	return enc_kind(e, m, m->form - UCDDL_MSG_FN, NULL, s);
}

// A map or an array of fields. Inline: each handler only has its own code.
static inline __attribute__((always_inline)) bool enc_fields(struct ucbor_enc *e, const struct ucddl_msg *m,
															 const uint8_t *s, bool map)
{
	const struct ucddl_field *f, *end = m->fields + m->n, *last = m->fields;
	uint8_t gap = 0;
	uint8_t n   = 0;

	for (f = m->fields; f < end; f++) {
		if (written(m, f, s)) {
			n   += gap + 1 + (map ? 0 : f->key);
			gap  = 0;
			last = f + 1;
		} else if (!map) {
			gap++;
		}
	}

	if (map)
		ucbor_enc_map(e, n);
	else
		ucbor_enc_array(e, n);

	for (f = m->fields; f < last; f++) {
		// Array: an absent item before another one is written if it has a default value or is a list, otherwise
		// it fails
		if (map) {
			if (!written(m, f, s))
				continue;
			ucbor_enc_uint(e, f->key);
		}

		if (!enc_field(e, m, f, s))
			return false;
	}

	return true;
}

// -----------------------------------------------------------------------------

bool ucddl_enc(struct ucbor_enc *e, const struct ucddl_msg *m, const void *s)
{
	size_t at = e->len;

	if (m->t->enc != NULL && enc_msg(e, m, s) && ucbor_enc_ok(e))
		return true;

	ucbor_enc_rewind(e, at);

	return false;
}

// -----------------------------------------------------------------------------
// Handlers: forms of a message

#define HANDLER(name) \
	bool ucddl_enc_##name(struct ucbor_enc *e, const struct ucddl_msg *m, const struct ucddl_field *f, \
						  const uint8_t *s)

HANDLER(map)
{
	return enc_fields(e, m, s, true);
}

HANDLER(array)
{
	return enc_fields(e, m, s, false);
}

static __attribute__((noinline)) bool enc_both(struct ucbor_enc *e, const struct ucddl_msg *m, const uint8_t *s,
											   bool map)
{
	return enc_fields(e, m, s, map);
}

HANDLER(maps)
{
	return enc_both(e, m, s, true);
}

HANDLER(arrays)
{
	return enc_both(e, m, s, false);
}

// -----------------------------------------------------------------------------
// Handlers: values

HANDLER(uint)
{
	uint64_t v = 0;

	memcpy(&v, s + f->offset, f->size);
	ucbor_enc_uint(e, v);

	return VALID(ucddl_in_limits(m, f, v));
}

HANDLER(int)
{
	const int32_t *lim = &m->t->lim[f->aux];
	uint8_t  shift = 32 - 8 * f->size;
	uint32_t u     = 0;

	memcpy(&u, s + f->offset, f->size);

	int32_t v = (int32_t)(u << shift) >> shift;

	ucbor_enc_int(e, v);

	return VALID(v >= lim[0] && v <= lim[1]);
}

HANDLER(bool)
{
	bool v = s[f->offset];

	ucbor_enc_bool(e, v);

	return VALID(ucddl_in_limits(m, f, v));
}

HANDLER(int64)
{
	const int32_t *lim = &m->t->lim[f->aux];
	int64_t v;

	memcpy(&v, s + f->offset, sizeof(v));
	ucbor_enc_int(e, v);

	return VALID(v >= ucddl_lim64(lim) && v <= ucddl_lim64(lim + 3));
}

HANDLER(enum)
{
	const int32_t *lim = &m->t->lim[f->aux + 3];

	for (int32_t i = lim[0]; i > 0; i--) {
		if (memcmp(s + f->offset, &lim[i], f->size) == 0) {
			ucbor_enc_int(e, lim[i]);
			return true;
		}
	}

	return false;
}

HANDLER(mask)
{
	uint64_t v = 0;

	memcpy(&v, s + f->offset, f->size);
	ucbor_enc_uint(e, v);

	return VALID((v & ~(uint64_t)ucddl_lim64(&m->t->lim[f->aux])) == 0);
}

HANDLER(fixed)
{
	ucbor_enc_raw(e, &m->t->lim[f->aux], f->size);

	return true;
}

// -----------------------------------------------------------------------------
// Handlers: strings

HANDLER(bytes)
{
	ucbor_enc_bstr(e, s + f->offset, f->size);

	return true;
}

HANDLER(bstr)
{
	const struct ucddl_view *view = (const void *)(s + f->offset);

	ucbor_enc_bstr(e, view->p, view->len);

	return VALID(ucddl_in_limits(m, f, view->len));
}

HANDLER(tstr)
{
	const struct ucddl_view *view = (const void *)(s + f->offset);

	ucbor_enc_tstr_n(e, (const char *)view->p, view->len);

	return VALID(ucddl_in_limits(m, f, view->len));
}

HANDLER(cstr)
{
	const char *str = *(const char *const *)(s + f->offset);
	size_t      len = strlen(str);

	ucbor_enc_tstr_n(e, str, len);

	return VALID(ucddl_in_limits(m, f, len));
}

HANDLER(raw)
{
	const struct ucddl_view *view = (const void *)(s + f->offset);

	ucbor_enc_raw(e, view->p, view->len);

	return view->len > 0;
}

// -----------------------------------------------------------------------------
// Handlers: structures

HANDLER(msg)
{
	return enc_msg(e, m->t->sub[f->aux], s + f->offset);
}

HANDLER(ptr)
{
	return enc_msg(e, m->t->sub[f->aux], *(const uint8_t *const *)(s + f->offset));
}

// -----------------------------------------------------------------------------
// Handlers: lists

static bool enc_items(struct ucbor_enc *e, const struct ucddl_msg *m, const struct ucddl_field *f, const uint8_t *s)
{
	const struct ucddl_msg *item = m->t->sub[f->aux];
	const uint8_t *p = s + f->offset;
	uint8_t n = s[f->has];

	if (n < item->fields->key || n > item->n)
		return false;

	for (; n > 0; n--, p += item->size) {
		if (!enc_field(e, item, item->fields, p))
			return false;

		if (item->form == UCDDL_MSG_PAIR && !enc_field(e, item, item->fields + 1, p))
			return false;
	}

	return true;
}

HANDLER(list)
{
	if (m->t->sub[f->aux]->form == UCDDL_MSG_PAIR)
		ucbor_enc_map(e, s[f->has]);
	else
		ucbor_enc_array(e, s[f->has]);

	return enc_items(e, m, f, s);
}

HANDLER(tail)
{
	const struct ucddl_field *last = m->fields + m->n - 1;
	size_t n = s[last->has];

	for (f = m->fields; f < last; f++)
		n += 1 + f->key;

	ucbor_enc_array(e, n);

	for (f = m->fields; f < last; f++) {
		if (!enc_field(e, m, f, s))
			return false;
	}

	return enc_items(e, m, last, s);
}

// -----------------------------------------------------------------------------
// Handlers: groups

// Adds it before what was encoded since at. Inline: no cost if only one handler is linked.
static inline __attribute__((always_inline)) bool insert_head(struct ucbor_enc *e, size_t at, const uint8_t *head,
															  size_t n)
{
	size_t len = e->len - at;

	ucbor_enc_raw(e, head, n);
	if (!ucbor_enc_ok(e))
		return false;

	memmove(e->buf + at + n, e->buf + at, len);
	memcpy(e->buf + at, head, n);

	return true;
}

HANDLER(repeat)
{
	return enc_items(e, m, f, s);
}

HANDLER(group)
{
	for (f = m->fields; f < m->fields + m->n; f++) {
		if (written(m, f, s) && !enc_field(e, m, f, s))
			return false;
	}

	return true;
}

HANDLER(seq)
{
	uint8_t head[9];
	struct ucbor_enc h;
	struct ucbor_dec d;
	size_t  at = e->len;
	size_t  n  = 0;

	if (!ucddl_enc_group(e, m, f, s) || !ucbor_enc_ok(e))
		return false;

	// A group can have a variable number of items
	ucbor_dec_init(&d, e->buf + at, e->len - at);
	for (; d.p < d.end && ucbor_dec_ok(&d); n++)
		ucbor_dec_skip(&d);

	// A raw item with an indefinite length cannot be counted
	if (!ucbor_dec_ok(&d))
		return false;

	ucbor_enc_init(&h, head, sizeof(head));
	ucbor_enc_array(&h, n);

	return insert_head(e, at, head, h.len);
}

// -----------------------------------------------------------------------------
// Handlers: maps with other keys

HANDLER(keys)
{
	const uint8_t *key = (const uint8_t *)&m->t->lim[m->fields[m->n].aux];
	const struct ucddl_field *end = m->fields + m->n;
	uint8_t n = 0;

	for (f = m->fields; f < end; f++)
		n += written(m, f, s);

	ucbor_enc_map(e, n);

	for (f = m->fields; f < end; key += f->key, f++) {
		if (!written(m, f, s))
			continue;

		ucbor_enc_raw(e, key, f->key);
		if (!enc_field(e, m, f, s))
			return false;
	}

	return true;
}

HANDLER(open)
{
	uint8_t head[9];
	struct ucbor_enc h;
	struct ucbor_dec d;
	size_t at = e->len;

	if (!enc_msg(e, m->t->sub[m->fields[m->n].aux], s) || !ucbor_enc_ok(e))
		return false;

	ucbor_dec_init(&d, e->buf + at, e->len - at);

	size_t n   = ucbor_dec_map(&d);
	size_t old = d.p - (e->buf + at);

	for (f = m->fields; f < m->fields + m->n; f++) {
		if (!enc_items(e, m, f, s))
			return false;
		n += s[f->has];
	}

	// The count is in the header of the known fields
	ucbor_enc_init(&h, head, sizeof(head));
	ucbor_enc_map(&h, n);

	if (!insert_head(e, at, head, h.len - old))
		return false;

	memcpy(e->buf + at, head, h.len);

	return true;
}

// -----------------------------------------------------------------------------
// Handlers: arrays of numbers

HANDLER(bits)
{
	const int32_t *lim = &m->t->lim[f->aux];
	uint64_t bits = 0;
	uint8_t  n    = 0;

	memcpy(&bits, s + f->offset, f->size);

	for (uint64_t v = bits; v != 0; v &= v - 1)
		n++;

	if (n < (uint32_t)lim[3] || n > (uint32_t)lim[4])
		return false;

	ucbor_enc_array(e, n);

	for (uint8_t i = 0; bits != 0; i++, bits >>= 1) {
		if (!(bits & 1))
			continue;
		if (!ucddl_in_limits(m, f, i))
			return false;
		ucbor_enc_uint(e, i);
	}

	return true;
}

HANDLER(typed)
{
	const int32_t *lim = &m->t->lim[f->aux];
	uint16_t n;

	memcpy(&n, s + f->offset, sizeof(n));

	if (!ucddl_in_limits(m, f, n))
		return false;

	ucbor_enc_tag(e, lim[4]);
	ucbor_enc_bstr(e, s + lim[3], (size_t)n << ucddl_typed_shift(lim[4]));

	return true;
}

// -----------------------------------------------------------------------------
// Handlers: an item inside another one

HANDLER(wrap)
{
	const struct ucddl_msg *sub = m->t->sub[f->aux];

	return enc_kind(e, sub, sub->form - UCDDL_MSG_FN, NULL, s);
}

HANDLER(tag)
{
	f = m->fields;
	ucbor_enc_tag(e, f[1].offset | (uint32_t)f[1].aux << 16);

	return enc_field(e, m, f, s);
}

HANDLER(ne)
{
	size_t at = e->len;

	f = m->fields;
	if (!enc_field(e, m, f, s) || !ucbor_enc_ok(e))
		return false;

	return e->len - at != f[1].size || memcmp(e->buf + at, &m->t->lim[f[1].aux], f[1].size) != 0;
}

HANDLER(inner)
{
	return enc_field(e, m, m->fields, s);
}

HANDLER(some)
{
	size_t at = e->len;

	// 0xa0: empty map
	return enc_msg(e, m->t->sub[m->fields->aux], s) && ucbor_enc_ok(e) && e->buf[at] != 0xa0;
}

HANDLER(cbor)
{
	uint8_t head[9];
	struct ucbor_enc h;
	size_t  at = e->len;

	if (!enc_field(e, m, m->fields, s) || !ucbor_enc_ok(e))
		return false;

	size_t len = e->len - at;

	// The length is only known now: makes room for it
	ucbor_enc_init(&h, head, sizeof(head));
	ucbor_enc_bstr(&h, e->buf + at, len);

	return insert_head(e, at, head, h.len - len);
}

// -----------------------------------------------------------------------------
// Handlers: choices

HANDLER(choice)
{
	for (uint8_t i = 0; i < m->n; i++) {
		if (m->fields[i].key == s[0])
			return enc_field(e, m, &m->fields[i], s);
	}

	return false;
}

HANDLER(select)
{
	ucbor_enc_uint(e, s[0]);

	return ucddl_enc_choice(e, m, f, s);
}
