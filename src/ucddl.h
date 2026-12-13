// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#pragma once

#include "ucbor.h"

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "ucddl: little endian only"
#endif

// -----------------------------------------------------------------------------
// Encoder and decoder driven by tables, which tools/ucddl.py generates from CDDL

// In the buffer of the decoder, not copied. p NULL: absent, or null. For the encoder, a required one that cannot
// be null is empty
struct ucddl_view {
	const uint8_t *p;
	size_t         len;
};

// Type of a group choice that the decoder does not know, or whose content is wrong
#define UCDDL_UNKNOWN	0xff

// has of a soft field whose value was refused: the value is as absent, the rest of the message is decoded
#define UCDDL_REFUSED	2

// -----------------------------------------------------------------------------
// Tables

struct ucddl_msg;
struct ucddl_field;

// Handlers of a kind of field. s: structure that has the field.
// The generated code only refers to those that its CDDL needs, so that the others are not linked.
typedef bool ucddl_enc_fn(struct ucbor_enc *e, const struct ucddl_msg *m, const struct ucddl_field *f,
						  const uint8_t *s);
typedef void ucddl_dec_fn(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint8_t *s);

// UINT, INT, BOOL, strings: lim[aux], lim[aux + 1] are the limits of the value or of the length. None if the
// first one is larger. BOOL: 1, 1 for true only.
// INT64: limits are ucddl_lim64() of lim[aux] and of lim[aux + 3].
// ENUM: lim[aux], lim[aux + 1]: limits, lim[aux + 3]: count, then the values.
ucddl_enc_fn ucddl_enc_uint,	ucddl_enc_int;		// INT: 32 bits at most, always with limits
ucddl_dec_fn ucddl_dec_uint,	ucddl_dec_int;
ucddl_enc_fn ucddl_enc_int64,	ucddl_enc_enum;
ucddl_dec_fn ucddl_dec_int64,	ucddl_dec_enum;
ucddl_enc_fn ucddl_enc_bool,	ucddl_enc_fixed;	// FIXED: nothing in C. lim[aux]: size bytes, the encoded item
ucddl_dec_fn ucddl_dec_bool,	ucddl_dec_fixed;
ucddl_enc_fn ucddl_enc_bstr,	ucddl_enc_tstr;		// struct ucddl_view
ucddl_dec_fn ucddl_dec_bstr,	ucddl_dec_tstr;
ucddl_enc_fn ucddl_enc_bytes,	ucddl_enc_raw;		// uint8_t [size]. View of one encoded item
ucddl_dec_fn ucddl_dec_bytes,	ucddl_dec_raw;
ucddl_enc_fn ucddl_enc_msg,		ucddl_enc_list;		// structure. C array, has: offset of the count
ucddl_dec_fn ucddl_dec_msg,		ucddl_dec_list;
ucddl_enc_fn ucddl_enc_mask;						// unsigned. lim[aux], lim[aux + 1]: the bits that can be set
ucddl_dec_fn ucddl_dec_mask;
ucddl_enc_fn ucddl_enc_bits;						// list of numbers in C: bit n is the number n.
ucddl_dec_fn ucddl_dec_bits;						// lim[aux + 3], lim[aux + 4]: count
ucddl_enc_fn ucddl_enc_cstr;						// const char *
ucddl_enc_fn ucddl_enc_ptr;							// pointer to a structure
ucddl_dec_fn ucddl_dec_ptr;							// in the memory of ucbor_dec_mem()

// float or double. lim[aux]: low and high, or as INT64. A limit is the bits of the value, all inverted except the
// sign if negative.
ucddl_enc_fn ucddl_enc_float,	ucddl_enc_half;		// half: float in C, 2 bytes in CBOR, no limits
ucddl_dec_fn ucddl_dec_float,	ucddl_dec_half;
ucddl_dec_fn ucddl_dec_number;						// also from an integer

// RFC 8746, little endian. C array of numbers, also absent if empty: offset and size are those of its count, uint16_t.
// lim[aux], lim[aux + 1]: limits of the count, lim[aux + 3]: offset of the array, lim[aux + 4]: tag
ucddl_enc_fn ucddl_enc_typed;
ucddl_dec_fn ucddl_dec_typed;

// Item inside another one: sub[aux] has the form TAG, CBOR, NE or INNER, and its only field is in the same structure
ucddl_enc_fn ucddl_enc_wrap;
ucddl_dec_fn ucddl_dec_wrap;

// Forms of a message, f is not used.
// MAP: key of a field: its key. ARRAY: key of a field: items after the first one. Each only linked if a table uses it.
// MAPS and ARRAYS: the same in one function, for a file that has both.
ucddl_enc_fn ucddl_enc_map,		ucddl_enc_array,	ucddl_enc_maps,		ucddl_enc_arrays;
ucddl_dec_fn ucddl_dec_map,		ucddl_dec_array,	ucddl_dec_maps,		ucddl_dec_arrays;
// CHOICE, SELECT: the first byte of the structure is the key of its only field.
ucddl_enc_fn ucddl_enc_choice,	ucddl_enc_select;	// SELECT: 2 items of an array, the key and the content
ucddl_dec_fn ucddl_dec_choice,	ucddl_dec_select;
ucddl_dec_fn ucddl_dec_first;						// as CHOICE, but the key is the index: the first field that fits
ucddl_enc_fn ucddl_enc_tail;						// array whose last field is a C array, without its own header
ucddl_dec_fn ucddl_dec_tail;

// Array with optional or repeated items before others, GROUP: the same without its header, in another array or
// for a root. Key of a field: items that it needs, minus 1 (255: none)
ucddl_enc_fn ucddl_enc_seq,		ucddl_enc_group;
ucddl_dec_fn ucddl_dec_seq,		ucddl_dec_group;
ucddl_enc_fn ucddl_enc_repeat;						// field of these forms: as LIST, without a header
ucddl_dec_fn ucddl_dec_repeat;

// Map with other keys than 0 to 255. Key of a field: size of its encoded key.
// aux of fields[n]: index in lim of the encoded keys, one after the other
ucddl_enc_fn ucddl_enc_keys;
ucddl_dec_fn ucddl_dec_keys;

// Map with other entries than its fields, in lists of pairs: the fields. aux of fields[n]: index in sub of the
// message of the others, of the form KEYS. Key of the second field of the items: bits of the CBOR types of the keys
ucddl_enc_fn ucddl_enc_open;
ucddl_dec_fn ucddl_dec_open;

// NE: any other value, size of fields[1] bytes at its aux in lim are the encoded item.
// SOFT: in its own decoder, refused as absent; offset of fields[1] is its size.
ucddl_enc_fn ucddl_enc_tag,		ucddl_enc_cbor;		// TAG: offset and aux of fields[1]: number, low and high half
ucddl_dec_fn ucddl_dec_tag,		ucddl_dec_cbor;		// CBOR: in a byte string
ucddl_enc_fn ucddl_enc_ne;
ucddl_dec_fn ucddl_dec_ne;
ucddl_enc_fn ucddl_enc_inner;						// nothing around it: a second has, for a field of an optional group
ucddl_dec_fn ucddl_dec_inner;
ucddl_enc_fn ucddl_enc_some;						// map that is not empty: sub[aux] of fields[0]
ucddl_dec_fn ucddl_dec_some;
ucddl_dec_fn ucddl_dec_soft;

// One for each generated file
struct ucddl_tables {
	const int32_t                 *lim;		// uint32_t for the limits of unsigned values
	const struct ucddl_msg *const *sub;
	ucddl_enc_fn *const           *enc;		// by kind. NULL: not used in this direction
	ucddl_dec_fn *const           *dec;
};

// -----------------------------------------------------------------------------

// Is v in the limits lim[aux] and lim[aux + 1] of f? Shared by the encoder and the decoder
bool ucddl_in_limits(const struct ucddl_msg *m, const struct ucddl_field *f, uint64_t v);

static inline int64_t ucddl_lim64(const int32_t *lim)
{
	return (int64_t)((uint64_t)(uint32_t)lim[1] << 32 | (uint32_t)lim[0]);
}

enum ucddl_kind {
	UCDDL_K_MASK = 0x1f,	// index in enc and dec

	// Flags
	UCDDL_F_NULL = 0x20,	// null if absent
	UCDDL_F_DEF = 0x40,		// lim[aux + 2]: value if absent. List: empty if absent
	UCDDL_F_OPT = 0x80,

	// Required if has is set. has: flag of an optional group, the same one for its fields
	UCDDL_F_GROUP = UCDDL_F_NULL | UCDDL_F_OPT,
};

#define UCDDL_HAS_PTR	0xfe	// the field starts with a pointer, NULL if absent
#define UCDDL_NO_HAS	0xff

struct ucddl_field {
	uint8_t  key;			// Map: key. Array: items after the first one. Choice: enum ucbor_type. Select: type
	uint8_t  kind;
	uint8_t  has;			// offset of the has_ flag, or of the count
	uint8_t  size;			// of an integer or of BYTES
	uint16_t offset;
	uint16_t aux;			// index in lim or sub
};

enum ucddl_form {
	// One item of a C array: n is the maximum count, the key of the first field the minimum
	UCDDL_MSG_ITEM,			// field: value
	UCDDL_MSG_PAIR,			// fields: key and value

	UCDDL_MSG_FN,			// and above: index in enc and dec
};

struct ucddl_msg {
	const struct ucddl_field  *fields;
	const struct ucddl_tables *t;
	uint16_t                   size;		// of the structure
	uint8_t                    n;			// fields, 32 at most
	uint8_t                    form;
};

// -----------------------------------------------------------------------------

// log2 of the size of a number, from the tag of a typed array: bits 0 and 1, one more for a float
static inline uint8_t ucddl_typed_shift(uint32_t tag)
{
	return (tag & 3) + (tag >> 4 & 1);
}

bool ucddl_enc(struct ucbor_enc *e, const struct ucddl_msg *m, const void *s);
bool ucddl_dec(struct ucbor_dec *d, const struct ucddl_msg *m, void *s);

// -----------------------------------------------------------------------------
// List of a map encoded item by item (option append), for the generated _enc_begin(), _add() and _enc_end()

struct ucddl_list {
	size_t  map;		// head of the map
	size_t  at;			// head of the open list
	size_t  item;		// start of the item being added
	uint8_t n;			// items of the open list, 255 at most
	uint8_t open;		// open list + 1, 0: none
	uint8_t done;		// lists closed, a bit each: 8 lists at most
	bool    ok;			// the map is encoded
};

bool   ucddl_list_begin(struct ucddl_list *l, size_t map, bool ok);
bool   ucddl_list_add(struct ucbor_enc *e, struct ucddl_list *l, uint8_t list, const uint8_t *key, size_t len);
bool   ucddl_list_added(struct ucbor_enc *e, struct ucddl_list *l, bool ok);
bool   ucddl_list_end(struct ucbor_enc *e, struct ucddl_list *l);

// -----------------------------------------------------------------------------
// List decoded item by item (option stream): the decoder leaves it in the structure as a view, and the generated _next() reads its
// items from there, one structure for all of them. For the generated _dec_begin(), _next() and _dec_end()

struct ucddl_iter {
	const uint8_t *p;		// next item of the list
	const uint8_t *end;		// end of the list, before its break
	size_t         left;	// items not read
};

// it on the list in view, which can be absent. From min to max items, as in the CDDL: otherwise error. d: the decoder of the
// message, after it was read
static inline bool ucddl_iter_open(struct ucddl_iter *it, struct ucbor_dec *d, const struct ucddl_view *view, size_t min, size_t max)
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

// true: there is an item, to read with sub: a decoder on this item alone. Then ucddl_iter_dec()
static inline bool ucddl_iter_next(struct ucbor_dec *d, struct ucddl_iter *it, struct ucbor_dec *sub)
{
	if (it->left == 0)
		return false;

	it->left--;

	*sub      = *d;
	sub->p    = it->p;
	sub->end  = it->end;
	sub->open = 0;

	return true;
}

// ok: the item was decoded by sub, otherwise d fails. The structures behind pointers that it took are kept
static inline bool ucddl_iter_dec(struct ucbor_dec *d, struct ucddl_iter *it, const struct ucbor_dec *sub, bool ok)
{
	it->p  = sub->p;
	d->mem = sub->mem;

	if (!ok)
		ucbor_dec_fail(d);

	return ok;
}

// true: the n lists, one iterator each from it, are read entirely, and the message has no error
bool ucddl_iter_end(struct ucbor_dec *d, const struct ucddl_iter *it, uint8_t n);
