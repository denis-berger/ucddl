// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <stdio.h>

#include "log-msg.h"

// -----------------------------------------------------------------------------

static void hex(const char *what, const uint8_t *p, size_t len)
{
	printf("%s:", what);
	for (size_t i = 0; i < len; i++)
		printf(" %02x", p[i]);
	putchar('\n');
}

// -----------------------------------------------------------------------------

static void put(const struct stream_log *l)
{
	printf("  %.*s:", (int)l->source.len, (const char *)l->source.p);
	for (int i = 0; i < l->values_n; i++)
		printf(" %u", l->values[i]);
	putchar('\n');
}

// -----------------------------------------------------------------------------

static void read_other()
{
	// {_ 1: (_ "pum", "p-2"), 2: [_ 10, 11, 12]}: a map and an array of an indefinite length, a text in 2 chunks
	uint8_t buf[] = {
		0xbf, 0x01, 0x7f, 0x63, 0x70, 0x75, 0x6d, 0x63, 0x70, 0x2d, 0x32, 0xff, 0x02, 0x9f, 0x0a, 0x0b,
		0x0c, 0xff, 0xff,
	};

	size_t            len = sizeof(buf);
	struct stream_log l;
	struct ucbor_dec  d;

	ucbor_dec_init(&d, buf, len);
	printf("ucbor_dec_init: %s\n", ucddl_dec(&d, &stream_log_msg, &l) ? "accepted" : "refused");

	ucbor_dec_init_indef(&d, buf, len);
	printf("ucbor_dec_init_indef: %s\n", ucddl_dec(&d, &stream_log_msg, &l) ? "accepted" : "refused");

	// Rewritten in place, with definite lengths and the chunks joined: then even ucbor_dec_init() accepts it
	len = ucbor_definite(buf, len);
	hex("ucbor_definite", buf, len);

	ucbor_dec_init(&d, buf, len);
	if (ucddl_dec(&d, &stream_log_msg, &l) && ucbor_dec_done(&d))
		put(&l);
}

// -----------------------------------------------------------------------------

static void write_stream()
{
	// A stream whose end is not known: [_ log, log, ...]. Each entry is encoded when it comes
	static const struct stream_log logs[] = {
		{
			.source   = { (const uint8_t *)"pump-1", 6 },
			.values   = { 1, 2 },
			.values_n = 2,
		},
		{
			.source   = { (const uint8_t *)"pump-2", 6 },
			.values   = { 300 },
			.values_n = 1,
		},
	};
	uint8_t          buf[64];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	ucbor_enc_indef(&e, UCBOR_ARRAY);

	for (size_t i = 0; i < sizeof(logs) / sizeof(logs[0]); i++)
		ucddl_enc(&e, &stream_log_msg, &logs[i]);		// false: nothing added

	ucbor_enc_break(&e);
	if (!ucbor_enc_ok(&e))
		return;

	hex("stream", buf, e.len);

	// By hand: the count of an indefinite array is found by reading it once, then ucbor_dec_close() reads its break
	struct ucbor_dec d;

	ucbor_dec_init_indef(&d, buf, e.len);
	size_t n = ucbor_dec_array(&d);

	for (size_t i = 0; i < n; i++) {
		struct stream_log l;

		if (ucddl_dec(&d, &stream_log_msg, &l))
			put(&l);
	}
	ucbor_dec_close(&d);

	printf("all read: %s\n", ucbor_dec_done(&d) ? "yes" : "no");
}

// -----------------------------------------------------------------------------

int main()
{
	read_other();
	write_stream();
	return 0;
}
