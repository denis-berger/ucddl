// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <stdio.h>

#include "senml-msg.h"
#include "ucddl-text.h"

// -----------------------------------------------------------------------------
// RFC 8428 7.3: a voltage and 6 currents, with a base name and a base time. In CBOR, the labels are integers:
// n is 0, bn is -2...
static const uint8_t rfc[] = {
	0x87, 0xa7, 0x21, 0x78, 0x1b, 0x75, 0x72, 0x6e, 0x3a, 0x64, 0x65, 0x76, 0x3a, 0x6f, 0x77, 0x3a,
	0x31, 0x30, 0x65, 0x32, 0x30, 0x37, 0x33, 0x61, 0x30, 0x31, 0x30, 0x38, 0x30, 0x30, 0x36, 0x3a,
	0x22, 0xfb, 0x41, 0xd3, 0x03, 0xa1, 0x5b, 0x00, 0x10, 0x62, 0x23, 0x61, 0x41, 0x20, 0x05, 0x00,
	0x67, 0x76, 0x6f, 0x6c, 0x74, 0x61, 0x67, 0x65, 0x01, 0x61, 0x56, 0x02, 0xfb, 0x40, 0x5e, 0x06,
	0x66, 0x66, 0x66, 0x66, 0x66, 0xa3, 0x00, 0x67, 0x63, 0x75, 0x72, 0x72, 0x65, 0x6e, 0x74, 0x06,
	0x24, 0x02, 0xfb, 0x3f, 0xf3, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0xa3, 0x00, 0x67, 0x63, 0x75,
	0x72, 0x72, 0x65, 0x6e, 0x74, 0x06, 0x23, 0x02, 0xfb, 0x3f, 0xf4, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	0xcd, 0xa3, 0x00, 0x67, 0x63, 0x75, 0x72, 0x72, 0x65, 0x6e, 0x74, 0x06, 0x22, 0x02, 0xfb, 0x3f,
	0xf6, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xa3, 0x00, 0x67, 0x63, 0x75, 0x72, 0x72, 0x65, 0x6e,
	0x74, 0x06, 0x21, 0x02, 0xf9, 0x3e, 0x00, 0xa3, 0x00, 0x67, 0x63, 0x75, 0x72, 0x72, 0x65, 0x6e,
	0x74, 0x06, 0x20, 0x02, 0xfb, 0x3f, 0xf9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a, 0xa3, 0x00, 0x67,
	0x63, 0x75, 0x72, 0x72, 0x65, 0x6e, 0x74, 0x06, 0x00, 0x02, 0xfb, 0x3f, 0xfb, 0x33, 0x33, 0x33,
	0x33, 0x33, 0x33,
};

// -----------------------------------------------------------------------------

static void out(void *ctx, char c)
{
	putchar(c);
}

// A number, or a decimal fraction m * 10^e10
static double num(const struct senml_numeric *n)
{
	if (n->type == 0)
		return n->number;

	double v = (double)n->decfrac.m;

	for (int32_t e = n->decfrac.e10; e > 0; e--)
		v *= 10;

	for (int32_t e = n->decfrac.e10; e < 0; e++)
		v /= 10;

	return v;
}

// -----------------------------------------------------------------------------

static int read_pack()
{
	static struct senml_SenML_Pack pack;		// 8 records: large for the stack of a device
	struct ucbor_dec               d;

	ucbor_dec_init(&d, rfc, sizeof(rfc));
	if (!ucddl_dec(&d, &senml_SenML_Pack_msg, &pack) || !ucbor_dec_done(&d)) {
		puts("not a SenML pack");
		return 1;
	}

	struct ucddl_view bn = { 0 }, bu = { 0 };
	double            bt = 0;

	for (int i = 0; i < pack.value_n; i++) {
		// The alternatives differ only by their value, at the end: v0 is enough for the fields before it, as C
		// allows in a union
		const struct senml_record    *r = &pack.value[i];
		const struct senml_record_v0 *c = &r->v0;

		if (c->bn.p != NULL)
			bn = c->bn;

		if (c->bu.p != NULL)
			bu = c->bu;

		if (c->has_bt)
			bt = num(&c->bt);

		struct ucddl_view u = c->u.p != NULL ? c->u : bu;

		printf("%.*s%.*s at %.3f: ", (int)bn.len, (const char *)bn.p, (int)c->n.len, (const char *)c->n.p,
			   bt + (c->has_t ? num(&c->t) : 0));

		if (r->type == 0)
			printf("%g %.*s\n", num(&r->v0.v) + (c->has_bv ? num(&c->bv) : 0), (int)u.len, (const char *)u.p);
		else if (r->type == 1)
			printf("\"%.*s\"\n", (int)r->v1.vs.len, (const char *)r->v1.vs.p);
		else if (r->type == 2)
			printf("%s\n", r->v2.vb ? "true" : "false");
		else
			printf("no value\n");
	}

	return 0;
}

// -----------------------------------------------------------------------------

static int write_pack()
{
	// The CDDL allows a decimal fraction: type 0 is a float
	static struct senml_SenML_Pack pack = {
		.value_n = 2,
		.value   = {
			{
				.type = 0,
				.v0   = {
					.bn     = { (const uint8_t *)"dev7:", 5 },
					.has_bt = true,
					.bt     = { .number = 1767225600 },
					.n      = { (const uint8_t *)"temp", 4 },
					.u      = { (const uint8_t *)"Cel", 3 },
					.v      = { .number = 21.5 },
				},
			},
			{
				.type = 1,
				.v1   = {
					.n  = { (const uint8_t *)"state", 5 },
					.vs = { (const uint8_t *)"ok", 2 },
				},
			},
		},
	};

	uint8_t          buf[64];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	if (!ucddl_enc(&e, &senml_SenML_Pack_msg, &pack))
		return 1;

	printf("written, %zu bytes: ", e.len);

	struct ucbor_dec d;

	ucbor_dec_init(&d, buf, e.len);
	if (!ucddl_print_json(&d, &senml_SenML_Pack_names, out, NULL))
		return 1;

	putchar('\n');
	return 0;
}

// -----------------------------------------------------------------------------

int main()
{
	return read_pack() || write_pack();
}
