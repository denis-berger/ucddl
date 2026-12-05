// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// message_1 of EDHOC, RFC 9528, with its CDDL as it is. The root is a group: its items follow each other without
// the header of an array, a CBOR sequence. The decoder needs the exact length, which tells whether the optional
// EAD at the end is there.

#include <stdio.h>

#include "edhoc-msg.h"

// RFC 9529: METHOD 3, SUITES_I [6, 2], G_X, C_I -24
static const uint8_t msg1[] = {
	0x03, 0x82, 0x06, 0x02, 0x58, 0x20, 0x8a, 0xf6, 0xf4, 0x30, 0xeb, 0xe1, 0x8d, 0x34, 0x18, 0x40,
	0x17, 0xa9, 0xa1, 0x1b, 0xf5, 0x11, 0xc8, 0xdf, 0xf8, 0xf8, 0x34, 0x73, 0x0b, 0x96, 0xc1, 0xb7,
	0xc8, 0xdb, 0xca, 0x2f, 0xc3, 0xb6, 0x37,
};

static void hex(const char *what, const uint8_t *p, size_t len)
{
	printf("%s:", what);
	for (size_t i = 0; i < len; i++)
		printf(" %02x", p[i]);
	putchar('\n');
}

static bool decode(const uint8_t *p, size_t len, struct edhoc_message_1 *m)
{
	struct ucbor_dec d;

	ucbor_dec_init(&d, p, len);
	return ucddl_dec(&d, &edhoc_message_1_msg, m) && ucbor_dec_done(&d);
}

int main()
{
	struct edhoc_message_1 m;

	if (!decode(msg1, sizeof(msg1), &m)) {
		puts("not a message_1");
		return 1;
	}

	// SUITES_I is one suite, or a list whose last one is the selected one
	int32_t selected = m.SUITES_I.type == 0 ? m.SUITES_I.v0[m.SUITES_I.v0_n - 1] : m.SUITES_I.v1;

	printf("method %d, selected suite %d\n", (int)m.METHOD, (int)selected);
	hex("G_X", m.G_X.p, m.G_X.len);
	if (m.C_I.type == 1)		// a small integer stands for the byte string of its encoding
		printf("C_I %d\n", m.C_I.v1);
	else
		hex("C_I", m.C_I.bstr.p, m.C_I.bstr.len);
	printf("EAD items: %d\n", m.ead_n);

	// The same with an EAD item: label 1 with a value, then the next one starts. No array, no count
	m.ead[0] = (struct edhoc_ead_entry){
		.ead_label = 1,
		.ead_value = { (const uint8_t *)"\x01\x02", 2 },
	};
	m.ead_n  = 1;

	uint8_t          buf[64];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	if (!ucddl_enc(&e, &edhoc_message_1_msg, &m))
		return 1;
	hex("with EAD", buf, e.len);

	// One byte missing: the item is cut. One byte too many: 0xf6 (null) cannot be an EAD label
	buf[e.len] = 0xf6;
	printf("1 byte less: %s, 1 more: %s\n", decode(buf, e.len - 1, &m) ? "accepted" : "refused",
	       decode(buf, e.len + 1, &m) ? "accepted" : "refused");
	return 0;
}
