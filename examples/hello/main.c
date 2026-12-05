// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// Encodes a reading, decodes it again, and prints it as JSON with the names of the CDDL.

#include <stdio.h>
#include <string.h>

#include "sensor-msg.h"
#include "ucddl-text.h"

static void out(void *ctx, char c)
{
	putchar(c);
}

int main()
{
	// Encode. The view points to the text: no copy
	struct hello_reading r = {
		.id           = 7,
		.temp         = 215,		// 21.5 °C
		.has_humidity = true,
		.humidity     = 40,
		.label        = { (const uint8_t *)"kitchen", 7 },
	};
	uint8_t          buf[64];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	if (!ucddl_enc(&e, &hello_reading_msg, &r)) {
		puts("encode: buffer too small or value out of the limits");
		return 1;
	}
	printf("CBOR, %zu bytes: ", e.len);
	for (size_t i = 0; i < e.len; i++)
		printf("%02x", buf[i]);
	putchar('\n');

	// Decode. label points into buf, which must stay as long as back
	struct hello_reading back;
	struct ucbor_dec     d;

	ucbor_dec_init(&d, buf, e.len);
	if (!ucddl_dec(&d, &hello_reading_msg, &back) || !ucbor_dec_done(&d)) {
		puts("decode: wrong message");
		return 1;
	}
	printf("id %u, temp %d (0.1 °C), label %.*s", back.id, back.temp, (int)back.label.len, (const char *)back.label.p);
	if (back.has_humidity)
		printf(", humidity %u %%", back.humidity);
	putchar('\n');

	// JSON, for logs: names from sensor-msg.c, generated with --names
	ucbor_dec_init(&d, buf, e.len);
	if (!ucddl_print_json(&d, &hello_reading_names, out, NULL))
		return 1;
	putchar('\n');
	return 0;
}
