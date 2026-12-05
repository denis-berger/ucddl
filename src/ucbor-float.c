// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucddl.h"

// Only integer operations: those of libgcc on double are large, and floats are rare

// -----------------------------------------------------------------------------

#define F64_MAN		(((uint64_t)1 << 52) - 1)
#define F64_INF		0x7ff

static inline uint8_t man_bits(uint8_t size) { return size == 2 ? 10 : 23; }
static inline int16_t exp_max(uint8_t size)  { return size == 2 ? 31 : 255; }

// -----------------------------------------------------------------------------
// Bits of floats

// Bits of a float of 2 or 4 bytes to those of a double
static uint64_t widen(uint32_t v, uint8_t size)
{
	uint8_t  bits = man_bits(size);
	int16_t  max  = exp_max(size);
	int16_t  exp  = v >> bits & max;
	uint64_t man  = (uint64_t)(v & (((uint32_t)1 << bits) - 1)) << (52 - bits);
	uint64_t sign = (uint64_t)(v >> (8 * size - 1)) << 63;

	if (exp == max) {
		exp = F64_INF;
	} else if (exp > 0 || man > 0) {
		// Subnormal: there is no hidden bit
		if (exp > 0)
			man |= F64_MAN + 1;
		else
			exp = 1;

		for (exp += 1023 - max / 2; man <= F64_MAN; exp--)
			man <<= 1;
		man &= F64_MAN;
	}

	return sign | (uint64_t)exp << 52 | man;
}

// Rounded to the nearest. false: too large
static bool narrow(uint64_t v, uint8_t size, uint32_t *result)
{
	uint8_t  bits  = man_bits(size);
	uint8_t  shift = 52 - bits;
	int16_t  max   = exp_max(size);
	int16_t  exp   = v >> 52 & F64_INF;
	uint64_t man   = v & F64_MAN;
	uint32_t sign  = (uint32_t)(v >> 63) << (8 * size - 1);

	if (exp == F64_INF) {
		// Infinite, or not a number
		*result = sign | (uint32_t)max << bits | (uint32_t)(man >> shift) | (uint32_t)(man != 0) << (bits - 1);
		return true;
	}

	exp += max / 2 - 1023;

	if (exp <= 0) {
		man |= F64_MAN + 1;
		shift = exp < -bits - 1 ? 63 : shift + 1 - exp;
		exp   = 0;
	}

	uint64_t half = (uint64_t)1 << (shift - 1);
	uint64_t rest = man & (2 * half - 1);
	uint32_t r    = man >> shift;

	r += rest > half || (rest == half && (r & 1));

	// The rounding can also increment the exponent
	if (exp >= max || (r += (uint32_t)exp << bits) >= (uint32_t)max << bits)
		return false;

	*result = sign | r;

	return true;
}

// -----------------------------------------------------------------------------
// Encoder

void ucbor_enc_f64(struct ucbor_enc *e, double v)
{
	uint8_t  b[9] = { 0xfb };
	uint64_t u;

	memcpy(&u, &v, sizeof(u));
	for (uint8_t i = 8; i > 0; i--, u >>= 8)
		b[i] = u;

	ucbor_enc_raw(e, b, sizeof(b));
}

void ucbor_enc_f32(struct ucbor_enc *e, float v)
{
	uint8_t  b[5] = { 0xfa };
	uint32_t u;

	memcpy(&u, &v, sizeof(u));
	for (uint8_t i = 4; i > 0; i--, u >>= 8)
		b[i] = u;

	ucbor_enc_raw(e, b, sizeof(b));
}

bool ucbor_enc_f16(struct ucbor_enc *e, float v)
{
	uint32_t u;

	memcpy(&u, &v, sizeof(u));
	if (!narrow(widen(u, 4), 2, &u))
		return false;

	ucbor_enc_raw(e, (uint8_t []) { 0xf9, u >> 8, u }, 3);

	return true;
}

// -----------------------------------------------------------------------------
// Decoder

static uint64_t get_f64(struct ucbor_dec *d)
{
	uint64_t v = 0;

	if (ucbor_dec_type(d) != UCBOR_FLOAT) {
		ucbor_dec_fail(d);
		return 0;
	}

	uint8_t size = 1 << ((*d->p & 0x1f) - 24);

	if (d->end - d->p <= size) {
		ucbor_dec_fail(d);
		return 0;
	}

	d->p++;
	for (uint8_t i = 0; i < size; i++)
		v = v << 8 | *d->p++;

	return size == 8 ? v : widen(v, size);
}

// v: bits of a double. size 4: as a float
static void store_float(struct ucbor_dec *d, void *p, uint8_t size, uint64_t v)
{
	uint32_t u = 0;

	if (size == 8) {
		memcpy(p, &v, sizeof(v));
		return;
	}

	if (!narrow(v, 4, &u))
		ucbor_dec_fail(d);
	memcpy(p, &u, sizeof(u));
}

double ucbor_dec_f64(struct ucbor_dec *d)
{
	double v;

	store_float(d, &v, sizeof(v), get_f64(d));

	return v;
}

float ucbor_dec_f32(struct ucbor_dec *d)
{
	float v;

	store_float(d, &v, sizeof(v), get_f64(d));

	return v;
}

// Only what can be encoded again
static uint64_t get_f16(struct ucbor_dec *d)
{
	uint64_t v = get_f64(d);
	uint32_t u;

	if (!narrow(v, 2, &u))
		ucbor_dec_fail(d);

	return v;
}

float ucbor_dec_f16(struct ucbor_dec *d)
{
	float v;

	store_float(d, &v, sizeof(v), get_f16(d));

	return v;
}

// Also integers
static uint64_t get_number(struct ucbor_dec *d)
{
	enum ucbor_type type = ucbor_dec_type(d);

	if (type != UCBOR_UINT && type != UCBOR_NINT)
		return get_f64(d);

	int64_t  i   = ucbor_dec_i64(d, INT64_MIN, INT64_MAX);
	uint64_t man = i < 0 ? -(uint64_t)i : (uint64_t)i;
	uint64_t v   = 0;

	if (man > 0) {
		uint16_t exp = 1023 + 63;

		for (; man >> 63 == 0; exp--)
			man <<= 1;

		// 11 bits too many. The rounding can also increment the exponent
		v = ((uint64_t)exp << 52) + (man >> 11 & F64_MAN);
		v += (man & 0x7ff) > 0x400 || ((man & 0x7ff) == 0x400 && (v & 1));
		v |= (uint64_t)(i < 0) << 63;
	}

	return v;
}

double ucbor_dec_num_f64(struct ucbor_dec *d)
{
	double v;

	store_float(d, &v, sizeof(v), get_number(d));

	return v;
}

float ucbor_dec_num_f32(struct ucbor_dec *d)
{
	float v;

	store_float(d, &v, sizeof(v), get_number(d));

	return v;
}

// -----------------------------------------------------------------------------
// Handlers

#define ENC(name) \
	bool ucddl_enc_##name(struct ucbor_enc *e, const struct ucddl_msg *m, const struct ucddl_field *f, \
						  const uint8_t *s)
#define DEC(name) \
	void ucddl_dec_##name(struct ucbor_dec *d, const struct ucddl_msg *m, const struct ucddl_field *f, uint8_t *s)

// The bits of a float have the order of its value, except that the negative ones are reversed
static bool float_in_limits(const struct ucddl_msg *m, const struct ucddl_field *f, const uint8_t *s)
{
	const int32_t *lim = &m->t->lim[f->aux];

	if (f->size == 4) {
		int32_t v;

		memcpy(&v, s + f->offset, sizeof(v));
		v = v < 0 ? v ^ INT32_MAX : v;

		return v >= lim[0] && v <= lim[1];
	}

	int64_t v;

	memcpy(&v, s + f->offset, sizeof(v));
	v = v < 0 ? v ^ INT64_MAX : v;

	return v >= ucddl_lim64(lim) && v <= ucddl_lim64(lim + 3);
}

ENC(float)
{
	if (f->size == 4) {
		float v;

		memcpy(&v, s + f->offset, sizeof(v));
		ucbor_enc_f32(e, v);
	} else {
		double v;

		memcpy(&v, s + f->offset, sizeof(v));
		ucbor_enc_f64(e, v);
	}

#ifdef UCDDL_LEAN
	// The caller gives values in their limits: see ucddl-enc.c
	return true;
#else
	return float_in_limits(m, f, s);
#endif
}

ENC(half)
{
	float v;

	memcpy(&v, s + f->offset, sizeof(v));

	return ucbor_enc_f16(e, v);
}

DEC(float)
{
	store_float(d, s + f->offset, f->size, get_f64(d));

	if (!float_in_limits(m, f, s))
		ucbor_dec_fail(d);
}

DEC(half)
{
	store_float(d, s + f->offset, f->size, get_f16(d));
}

DEC(number)
{
	store_float(d, s + f->offset, f->size, get_number(d));

	if (!float_in_limits(m, f, s))
		ucbor_dec_fail(d);
}
