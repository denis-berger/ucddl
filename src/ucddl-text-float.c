// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucddl-text.h"

// -----------------------------------------------------------------------------

#define ONE		((uint64_t)1 << 60)

// Digits of man * 2^exp, the first one is for 10^result. prec: bits of the float.
// The scale keeps 32 more bits in lo: each of its steps loses 2 units of lo at most, and up to 330 steps lose less
// than a unit of man.
static int16_t get_digits(uint64_t man, int16_t exp, uint8_t prec, bool pow2, char *b, uint8_t *count)
{
	uint32_t top  = man >> 32;
	uint32_t lo   = 0;
	int16_t  dec  = 0;
	uint8_t  n    = 0;

	// 1 <= value < 10, as man / ONE
	for (;;) {
		if (exp > -60 || (exp == -60 && man >= 10 * ONE)) {
			// * 8 / 10
			uint64_t q  = man / 5;
			uint32_t ql = (uint32_t)(((man % 5) << 32 | lo) / 5);

			man -= q + (lo < ql);
			lo  -= ql;
			exp -= 3;
			dec++;
		} else if (exp < -63) {
			// * 10 / 16
			uint64_t l = (uint64_t)(lo >> 1 | (uint32_t)man << 31) + (lo >> 3 | (uint32_t)man << 29);

			man  = (man >> 1) + (man >> 3) + (l >> 32);
			lo   = (uint32_t)l;
			exp += 4;
			dec--;
		} else {
			break;
		}

		while (man >> 63 == 0) {
			man   = man << 1 | lo >> 31;
			lo  <<= 1;
			exp--;
		}
	}

	man >>= -60 - exp;

	// Half of the distance to the next float, with a margin for the errors. Below a power of 2 it is shorter.
	uint64_t delta = man / top;

	delta   = prec > 31 ? delta >> (prec - 31) : delta << (31 - prec);
	delta  -= delta >> 6;
	delta >>= pow2;

	for (;;) {
		b[n++] = '0' + (man >> 60);
		man   &= ONE - 1;

		bool up = man > ONE / 2;

		if ((up ? ONE - man : man) < delta || n == 17) {
			while (up && n > 0 && ++b[n - 1] > '9')
				n--;

			if (n == 0) {
				b[n++] = '1';
				dec++;
			}

			break;
		}

		man   *= 10;
		delta *= 10;
	}

	while (n > 1 && b[n - 1] == '0')
		n--;

	*count = n;

	return dec;
}

void ucddl_text_float(struct ucbor_dec *d, void (*out)(void *ctx, char c), void *ctx)
{
	static const uint8_t precs[] = { 11, 24, 53 };
	static const int16_t emins[] = { -14, -126, -1022 };
	uint8_t  size = d->p < d->end ? ((*d->p & 0x1f) - 25) % 3u : 0;
	uint8_t  prec = precs[size];
	int16_t  emin = emins[size];
	double   v    = ucbor_dec_f64(d);
	char     b[17];
	uint64_t u;
	uint8_t  n;

	if (!ucbor_dec_ok(d))
		return;

	memcpy(&u, &v, sizeof(u));

	int16_t  exp = u >> 52 & 0x7ff;
	uint64_t man = u << 12 >> 1;

	if (exp == 0x7ff) {
		for (const char *s = "null"; *s != 0; s++)
			out(ctx, *s);
		return;
	}

	if (u >> 63)
		out(ctx, '-');

	if (exp == 0 && man == 0) {
		out(ctx, '0');
		return;
	}

	if (exp > 0)
		man |= (uint64_t)1 << 63;
	else
		exp = 1;

	for (exp -= 1023 + 63; man >> 63 == 0; exp--)
		man <<= 1;

	// Below the smallest normal float: fewer bits, the same distance on both sides
	int16_t lead = exp + 63;
	bool    pow2 = man << 1 == 0 && lead > emin;

	if (lead < emin)
		prec = emin - lead < prec ? prec - (emin - lead) : 1;

	int16_t dec = get_digits(man, exp, prec, pow2, b, &n);
	int16_t e   = 0;

	if (dec < -5 || dec > 16) {
		e   = dec;
		dec = 0;
	}

	for (int16_t i = dec < 0 ? dec : 0; i < n || i <= dec; i++) {
		if (i == dec + 1)
			out(ctx, '.');
		out(ctx, i >= 0 && i < n ? b[i] : '0');
	}

	if (e != 0) {
		out(ctx, 'e');
		if (e < 0) {
			out(ctx, '-');
			e = -e;
		}
		if (e >= 100)
			out(ctx, '0' + e / 100);
		if (e >= 10)
			out(ctx, '0' + e / 10 % 10);
		out(ctx, '0' + e % 10);
	}
}

// -----------------------------------------------------------------------------
// Here and not with ucddl_print_*(), which do not link the floats

struct num {
	void (*out)(void *ctx, char c);
	void  *ctx;
	bool   dot;
};

static void num_out(void *ctx, char c)
{
	struct num *n = ctx;

	n->dot |= c == '.' || c == 'e';
	n->out(n->ctx, c);
}

// With a dot, not to be read as an integer
void ucddl_text_put_float(struct ucbor_dec *d, uint8_t form, void (*out)(void *ctx, char c), void *ctx)
{
	struct ucbor_dec peek = *d;
	double           v    = ucbor_dec_f64(&peek);
	bool             yaml = form == UCDDL_TEXT_YAML;
	const char      *s    = NULL;

	if (v != v)
		s = yaml ? ".nan" : "NaN";
	else if (v - v != 0)
		s = v > 0 ? (yaml ? ".inf" : "Infinity") : (yaml ? "-.inf" : "-Infinity");

	if (s != NULL) {
		*d = peek;
		while (*s != 0)
			out(ctx, *s++);
		return;
	}

	struct num n = {
		.out = out,
		.ctx = ctx,
		.dot = false,
	};

	ucddl_text_float(d, num_out, &n);

	if (!n.dot && ucbor_dec_ok(d)) {
		out(ctx, '.');
		out(ctx, '0');
	}
}

void ucddl_put_float_num(const struct ucddl_out *o, const void *v, uint8_t size, uint8_t form)
{
	uint8_t          b[9];
	struct ucbor_dec d;

	ucbor_dec_init(&d, b, ucddl_float_cbor(b, v, size));
	if (form == UCDDL_TEXT_JSON)
		ucddl_text_float(&d, o->out, o->ctx);
	else
		ucddl_text_put_float(&d, form, o->out, o->ctx);
}

bool ucddl_text(struct ucbor_dec *d, const struct ucddl_names *names, enum ucddl_text_form form,
				void (*out)(void *ctx, char c), void *ctx)
{
	switch (form) {
	case UCDDL_TEXT_JSON:
		return ucddl_print_json(d, names, out, ctx);
	case UCDDL_TEXT_LINE:
		return ucddl_print_line(d, names, ucddl_text_put_float, out, ctx);
	case UCDDL_TEXT_YAML:
		return ucddl_print_yaml(d, names, ucddl_text_put_float, out, ctx);
	case UCDDL_TEXT_EDN:
		return ucddl_print_edn(d, names, ucddl_text_put_float, out, ctx);
	case UCDDL_TEXT_HEX:
		return ucddl_print_hex(d, names, ucddl_text_put_float, out, ctx);
	}

	return false;
}
