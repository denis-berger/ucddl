// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// A device sends the same message on 2 links: plain on a LoRaWAN network that it trusts, protected on cellular.
// The server refuses a replayed, changed or plain frame on the cellular link. First checked against the test
// vectors of RFC 8613.

#include <stdio.h>
#include <string.h>

#include "secure-msg.h"
#include "secure.h"

static void hex(const char *what, const uint8_t *p, size_t len)
{
	printf("%s:", what);
	for (size_t i = 0; i < len; i++)
		printf(" %02x", p[i]);
	putchar('\n');
}

// Stands for the flash of the device
static bool store(uint64_t limit)
{
	printf("  (stored: sequence numbers up to %llu)\n", (unsigned long long)limit);
	return true;
}

static bool store_quiet(uint64_t limit)
{
	return true;
}

// RFC 8613 C.1.1 and C.4: keys of the client, and the request with sequence number 20
static bool rfc8613()
{
	static const uint8_t secret[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	static const uint8_t salt[]   = { 0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40 };
	static const uint8_t key[]    = {
		0xf0, 0x91, 0x0e, 0xd7, 0x29, 0x5e, 0x6a, 0xd4, 0xb5, 0x4f, 0xc7, 0x93, 0x15, 0x43, 0x02, 0xff,
	};
	static const uint8_t iv[]     = { 0x46, 0x22, 0xd4, 0xdd, 0x6d, 0x94, 0x41, 0x68, 0xee, 0xfb, 0x54, 0x98, 0x7c };
	static const uint8_t plain[]  = { 0x01, 0xb3, 0x74, 0x76, 0x31 };
	static const uint8_t cipher[] = { 0x61, 0x2f, 0x10, 0x92, 0xf1, 0x77, 0x6f, 0x1c, 0x16, 0x68, 0xb3, 0x82, 0x5e };

	struct secure_ctx c;
	uint8_t           frame[64];

	if (!secure_init(&c, secret, sizeof(secret), salt, sizeof(salt), NULL, 0, (const uint8_t *)"\x01", 1, 20,
					 store_quiet))
		return false;

	size_t len = secure_protect(&c, LINK_PROTECTED, plain, sizeof(plain), frame, sizeof(frame));

	// frame: 83 40 41 14 4d, then the ciphertext and its tag
	return memcmp(c.sender_key, key, sizeof(key)) == 0 && memcmp(c.common_iv, iv, sizeof(iv)) == 0
		   && len == 5 + sizeof(cipher) && memcmp(frame + 5, cipher, sizeof(cipher)) == 0;
}

// What the server receives, and what it makes of it
static void server(struct secure_ctx *c, enum link_policy policy, const char *what, const uint8_t *frame, size_t len)
{
	uint8_t            buf[128];
	struct ucddl_view  msg;
	struct sec_reading r;
	struct ucbor_dec   d;

	if (!secure_unprotect(c, policy, frame, len, buf, sizeof(buf), &msg)) {
		printf("  %s: refused\n", what);
		return;
	}
	ucbor_dec_init(&d, msg.p, msg.len);
	if (ucddl_dec(&d, &sec_reading_msg, &r) && ucbor_dec_done(&d))
		printf("  %s: sensor %u, %d (0.1 °C)\n", what, r.id, r.temp);
}

int main()
{
	printf("RFC 8613 test vectors: %s\n", rfc8613() ? "same" : "DIFFERENT");

	// Shared by the 2 sides, for example written at production. Each side sends with its own ID
	static const uint8_t secret[] = "0123456789abcdef", salt[] = "salt";
	struct secure_ctx    dev, srv;

	if (!secure_init(&dev, secret, 16, salt, 4, (const uint8_t *)"\x07", 1, NULL, 0, 0, store) ||
	    !secure_init(&srv, secret, 16, salt, 4, NULL, 0, (const uint8_t *)"\x07", 1, 0, store_quiet))
		return 1;

	// The message, encoded once, the same for every link
	const struct sec_reading r = {
		.id   = 7,
		.temp = 215,
	};
	uint8_t                  msg[16];
	struct ucbor_enc         e;

	ucbor_enc_init(&e, msg, sizeof(msg));
	if (!ucddl_enc(&e, &sec_reading_msg, &r))
		return 1;
	hex("message", msg, e.len);

	uint8_t frame[64];
	size_t  len = secure_protect(&dev, LINK_PLAIN, msg, e.len, frame, sizeof(frame));

	hex("LoRaWAN, plain", frame, len);
	server(&srv, LINK_PLAIN, "LoRaWAN", frame, len);

	len = secure_protect(&dev, LINK_PROTECTED, msg, e.len, frame, sizeof(frame));
	hex("cellular, protected", frame, len);
	server(&srv, LINK_PROTECTED, "cellular", frame, len);

	// Attacks on the cellular link
	server(&srv, LINK_PROTECTED, "same frame again", frame, len);
	len = secure_protect(&dev, LINK_PROTECTED, msg, e.len, frame, sizeof(frame));
	frame[len - 9] ^= 1;		// last byte of the message
	server(&srv, LINK_PROTECTED, "1 bit changed", frame, len);
	frame[len - 9] ^= 1;
	server(&srv, LINK_PROTECTED, "same frame unchanged", frame, len);
	len = secure_protect(&dev, LINK_PLAIN, msg, e.len, frame, sizeof(frame));
	server(&srv, LINK_PROTECTED, "plain frame", frame, len);
	return 0;
}
