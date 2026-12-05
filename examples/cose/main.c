// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// COSE_Sign1 of RFC 9052, with its CDDL as it is: decodes a signed message, its protected headers, and encodes
// the Sig_structure, the bytes that the signature covers. A crypto library then checks the signature with them.

#include <stdio.h>

#include "cose-msg.h"
#include "ucddl-text.h"

// RFC 9052 C.2.1: protected {1: -7} (ES256), unprotected {4: '11'} (kid), payload "This is the content."
static const uint8_t c21[] = {
	0xd2, 0x84, 0x43, 0xa1, 0x01, 0x26, 0xa1, 0x04, 0x42, 0x31, 0x31, 0x54, 0x54, 0x68, 0x69, 0x73,
	0x20, 0x69, 0x73, 0x20, 0x74, 0x68, 0x65, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2e,
	0x58, 0x40, 0x8e, 0xb3, 0x3e, 0x4c, 0xa3, 0x1d, 0x1c, 0x46, 0x5a, 0xb0, 0x5a, 0xac, 0x34, 0xcc,
	0x6b, 0x23, 0xd5, 0x8f, 0xef, 0x5c, 0x08, 0x31, 0x06, 0xc4, 0xd2, 0x5a, 0x91, 0xae, 0xf0, 0xb0,
	0x11, 0x7e, 0x2a, 0xf9, 0xa2, 0x91, 0xaa, 0x32, 0xe1, 0x4a, 0xb8, 0x34, 0xdc, 0x56, 0xed, 0x2a,
	0x22, 0x34, 0x44, 0x54, 0x7e, 0x01, 0xf1, 0x1d, 0x3b, 0x09, 0x16, 0xe5, 0xa4, 0xc3, 0x45, 0xca,
	0xcb, 0x36,
};

static void out(void *ctx, char c)
{
	putchar(c);
}

static void hex(const char *what, const uint8_t *p, size_t len)
{
	printf("%s:", what);
	for (size_t i = 0; i < len; i++)
		printf(" %02x", p[i]);
	putchar('\n');
}

// header_map has 3 alternatives, with the same fields for the algorithm (1) and the key identifier (4): with an
// IV (5), a partial IV (6), or none
#define PUT_HEADERS(h)                                                              \
	do {                                                                            \
		if ((h).has_k1 && (h).k1.type == 0)                                         \
			printf("%s alg %d\n", what, (int)(h).k1.v0);                            \
		if ((h).k4.p != NULL)                                                       \
			printf("%s kid %.*s\n", what, (int)(h).k4.len, (const char *)(h).k4.p); \
	} while (0)

static void put_headers(const char *what, const struct cose_header_map *h)
{
	if (h->type == 0)
		PUT_HEADERS(h->v0);
	else if (h->type == 1)
		PUT_HEADERS(h->v1);
	else
		PUT_HEADERS(h->v2);
}

int main()
{
	struct cose_COSE_Sign1_Tagged m;
	struct ucbor_dec              d;

	ucbor_dec_init(&d, c21, sizeof(c21));
	if (!ucddl_dec(&d, &cose_COSE_Sign1_Tagged_msg, &m) || !ucbor_dec_done(&d)) {
		puts("not a COSE_Sign1");
		return 1;
	}
	const struct cose_COSE_Sign1 *s = &m.value;

	// The protected headers are a bstr that contains a map: raw keeps the bstr as it was received
	struct cose_header_map prot = { .type = 2 };		// empty
	size_t                 len;

	ucbor_dec_init(&d, s->protected.p, s->protected.len);
	const uint8_t *p = ucbor_dec_bstr(&d, &len);
	if (!ucbor_dec_done(&d))
		return 1;
	if (len != 0) {
		ucbor_dec_init(&d, p, len);
		if (!ucddl_dec(&d, &cose_header_map_msg, &prot) || !ucbor_dec_done(&d)) {
			puts("wrong protected headers");
			return 1;
		}
	}

	put_headers("protected", &prot);		// alg -7: ES256
	put_headers("unprotected", &s->unprotected);
	printf("payload %.*s\n", (int)s->payload.len, (const char *)s->payload.p);
	hex("signature", s->signature.p, s->signature.len);

	// What the signature covers: ["Signature1", protected, external_aad, payload]
	struct cose_Sig_structure sig = {
		.context        = { .type = 1 },		// "Signature1"
		.body_protected = s->protected,
		.external_aad   = { (const uint8_t *)"", 0 },
		.payload        = s->payload,
	};
	uint8_t          buf[128];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	if (!ucddl_enc(&e, &cose_Sig_structure_msg, &sig))
		return 1;
	hex("to be signed", buf, e.len);

	ucbor_dec_init(&d, c21, sizeof(c21));
	if (!ucddl_print_json(&d, &cose_COSE_Sign1_Tagged_names, out, NULL))
		return 1;
	putchar('\n');
	return 0;
}
