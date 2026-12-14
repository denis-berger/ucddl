// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// -----------------------------------------------------------------------------
// CBOR (RFC 8949) subset

enum ucbor_type {
	// major types
	UCBOR_UINT,
	UCBOR_NINT,
	UCBOR_BSTR,
	UCBOR_TSTR,
	UCBOR_ARRAY,
	UCBOR_MAP,
	UCBOR_TAG,
	UCBOR_SIMPLE,

	UCBOR_BOOL,
	UCBOR_NULL,
	UCBOR_FLOAT,

	UCBOR_END,
	UCBOR_ERR,
};

// -----------------------------------------------------------------------------
// Encoder

struct ucbor_enc {
	uint8_t *buf;
	size_t   size;
	size_t   len;
};

void ucbor_enc_init(struct ucbor_enc *e, void *buf, size_t size);

static inline bool ucbor_enc_ok(const struct ucbor_enc *e)
{
	return e->len <= e->size;
}

// Head of an item: its major type and its value, count or length. The functions that only write a head are
// inline: no call of their own, in a program that calls many of them.
void ucbor_enc_head(struct ucbor_enc *e, enum ucbor_type major, uint64_t v);

void ucbor_enc_int(struct ucbor_enc *e, int64_t v);
void ucbor_enc_bstr(struct ucbor_enc *e, const void *data, size_t len);
void ucbor_enc_tstr(struct ucbor_enc *e, const char *s);
void ucbor_enc_tstr_n(struct ucbor_enc *e, const char *s, size_t len);

// Items already encoded
void ucbor_enc_raw(struct ucbor_enc *e, const void *data, size_t len);
void ucbor_enc_byte(struct ucbor_enc *e, uint8_t b);

// f16: rounded, false if too large
void ucbor_enc_f64(struct ucbor_enc *e, double v);
void ucbor_enc_f32(struct ucbor_enc *e, float v);
bool ucbor_enc_f16(struct ucbor_enc *e, float v);

// Array or map whose count is only known at the end, 255 at most
size_t ucbor_enc_open(struct ucbor_enc *e, enum ucbor_type type);
void   ucbor_enc_close(struct ucbor_enc *e, size_t at, uint8_t n);

// Array or map of an indefinite length, for a stream: its items, then the break
void ucbor_enc_indef(struct ucbor_enc *e, enum ucbor_type type);
void ucbor_enc_break(struct ucbor_enc *e);

// array, map: n items / n pairs to encode next. rewind: drops what was encoded since len was at
static inline void ucbor_enc_uint(struct ucbor_enc *e, uint64_t v)  { ucbor_enc_head(e, UCBOR_UINT, v); }
static inline void ucbor_enc_tag(struct ucbor_enc *e, uint64_t tag) { ucbor_enc_head(e, UCBOR_TAG, tag); }
static inline void ucbor_enc_bool(struct ucbor_enc *e, bool v)      { ucbor_enc_head(e, UCBOR_SIMPLE, 20 + v); }
static inline void ucbor_enc_null(struct ucbor_enc *e)              { ucbor_enc_head(e, UCBOR_SIMPLE, 22); }
static inline void ucbor_enc_array(struct ucbor_enc *e, size_t n)   { ucbor_enc_head(e, UCBOR_ARRAY, n); }
static inline void ucbor_enc_map(struct ucbor_enc *e, size_t n)     { ucbor_enc_head(e, UCBOR_MAP, n); }
static inline void ucbor_enc_rewind(struct ucbor_enc *e, size_t at) { e->len = at; }

// -----------------------------------------------------------------------------
// Decoder: each read moves to the next item. After an error, reads return 0 or NULL.

struct ucbor_indef;

struct ucbor_dec {
	const uint8_t            *p;
	const uint8_t            *end;
	const struct ucbor_indef *indef;		// NULL: indefinite lengths are refused
	uint8_t                  *mem;		// see ucbor_dec_mem()
	uint8_t                  *mem_end;
	uint8_t                   depth;
	uint8_t                   open;		// arrays and maps of an indefinite length whose break is not read
	bool                      err;
};

void ucbor_dec_init(struct ucbor_dec *d, const void *buf, size_t len);

// Also accepts arrays and maps of an indefinite length, 16 levels at most. Strings in chunks: only skipped,
// see ucbor_definite().
void ucbor_dec_init_indef(struct ucbor_dec *d, const void *buf, size_t len);

// After init, only for generated messages that have pointers: place for the structures they point to, which must
// stay as long as the message. depth: pointers one inside the other, at most.
static inline void ucbor_dec_mem(struct ucbor_dec *d, void *buf, size_t size, uint8_t depth)
{
	d->mem     = buf;
	d->mem_end = d->mem + size;
	d->depth   = depth;
}

// fail: for errors found by the caller. done: no error and everything read
static inline bool ucbor_dec_ok(const struct ucbor_dec *d)   { return !d->err; }
static inline void ucbor_dec_fail(struct ucbor_dec *d)       { d->err = true; }
static inline bool ucbor_dec_done(const struct ucbor_dec *d) { return !d->err && d->p == d->end; }

// Type of the next item, which is not read
enum ucbor_type ucbor_dec_type(const struct ucbor_dec *d);

// Value, count or length of an item of this major type, else error. The functions that only read a head
// are inline.
uint64_t ucbor_dec_get(struct ucbor_dec *d, enum ucbor_type type);

// array, map: number of items / pairs, never more than the bytes left can hold
static inline uint64_t ucbor_dec_u64(struct ucbor_dec *d)   { return ucbor_dec_get(d, UCBOR_UINT); }
static inline uint64_t ucbor_dec_tag(struct ucbor_dec *d)   { return ucbor_dec_get(d, UCBOR_TAG); }
static inline size_t   ucbor_dec_array(struct ucbor_dec *d) { return ucbor_dec_get(d, UCBOR_ARRAY); }
static inline size_t   ucbor_dec_map(struct ucbor_dec *d)   { return ucbor_dec_get(d, UCBOR_MAP); }

// Out of range: error
uint32_t ucbor_dec_u32(struct ucbor_dec *d, uint32_t max);
int32_t  ucbor_dec_i32(struct ucbor_dec *d, int32_t min, int32_t max);
int64_t  ucbor_dec_i64(struct ucbor_dec *d, int64_t min, int64_t max);
bool     ucbor_dec_bool(struct ucbor_dec *d);
void     ucbor_dec_null(struct ucbor_dec *d);

// Float of 2, 4 or 8 bytes, not an integer. f32: rounded, too large: error
double ucbor_dec_f64(struct ucbor_dec *d);
float  ucbor_dec_f32(struct ucbor_dec *d);
float  ucbor_dec_f16(struct ucbor_dec *d);			// only a value that 2 bytes can have

// Also from an integer
double ucbor_dec_num_f64(struct ucbor_dec *d);
float  ucbor_dec_num_f32(struct ucbor_dec *d);

// Points into the buffer. Text has no final 0, and its UTF-8 is not checked.
const uint8_t *ucbor_dec_bstr(struct ucbor_dec *d, size_t *len);
const char    *ucbor_dec_tstr(struct ucbor_dec *d, size_t *len);

// After the last item of each array and map, also empty or of a definite length. Only needed after
// ucbor_dec_init_indef().
void ucbor_dec_close(struct ucbor_dec *d);

// One item, with all its content
void ucbor_dec_skip(struct ucbor_dec *d);

// The key of a map entry, an unsigned integer. UINT32_MAX for any other key, which is skipped: the caller skips
// its value. A key below 32 whose bit is in known is added to *seen, and fails the decoder if it was there already.
uint32_t ucbor_dec_key(struct ucbor_dec *d, uint32_t *seen, uint32_t known);

// The same for an integer key above INT32_MIN, INT32_MIN for any other: the bit of a key is key - base, if below 32
int32_t ucbor_dec_ikey(struct ucbor_dec *d, uint32_t *seen, uint32_t known, int32_t base);

// The next item, which is not read, is this integer or string
bool ucbor_dec_same(const struct ucbor_dec *d, const void *item, size_t len);

// Reads the next item, which must be these bytes: a fixed value in its shortest form
void ucbor_dec_fixed(struct ucbor_dec *d, const void *item, size_t len);

// For strings in chunks, which the decoder cannot return: replaces indefinite lengths by definite ones in buf, for
// one or several items, and joins the chunks. Returns the new length, never larger. 0: not CBOR, nested too deep,
// or no place for a count above 255 (buf is then damaged). Not inside byte strings.
size_t ucbor_definite(void *buf, size_t len);
