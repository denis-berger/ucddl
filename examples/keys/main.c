// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// Each way to write a map key in keys.cddl: encodes a reading, decodes it again, and prints it as JSON.

#include <stdio.h>
#include <string.h>

#include "keys-msg.h"
#include "ucddl-text.h"

#define TEXT(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static void out(void *ctx, char c)
{
	putchar(c);
}

int main()
{
	struct keys_reading r = {
		.id          = 7,
		.temp        = 215,		// 21.5 °C
		.has_k3      = true,
		.k3          = 40,
		.has_k4      = true,
		.k4          = true,
		.has_k_1     = true,
		.k_1         = 100000,
		.has_k300    = true,
		.k300        = false,
		.has_battery = true,
		.battery     = 80,
		.unit        = TEXT("C"),
		.serial      = TEXT("SN-0042"),
		.place       = TEXT("cellar"),
		.room_name   = TEXT("kitchen"),
		.has_link    = true,
		.link        = {
			.src_node = 1,
			.dst_node = 2,
		},
		.has_heater  = true,
		.heater      = true,
		.has_fan_on  = true,
		.fan_on      = false,
	};
	uint8_t          buf[128];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	if (!ucddl_enc(&e, &keys_reading_msg, &r)) {
		puts("encode: buffer too small or value out of the limits");
		return 1;
	}
	printf("CBOR, %zu bytes: ", e.len);
	for (size_t i = 0; i < e.len; i++)
		printf("%02x", buf[i]);
	putchar('\n');

	struct keys_reading back;
	struct ucbor_dec    d;

	ucbor_dec_init(&d, buf, e.len);
	if (!ucddl_dec(&d, &keys_reading_msg, &back) || !ucbor_dec_done(&d)) {
		puts("decode: wrong message");
		return 1;
	}
	if (back.id != r.id || back.temp != r.temp || back.k_1 != r.k_1 || back.battery != r.battery
		|| back.link.dst_node != r.link.dst_node || back.serial.len != r.serial.len
		|| memcmp(back.serial.p, r.serial.p, r.serial.len) != 0) {
		puts("decode: not the same");
		return 1;
	}

	// The JSON has the C names of the numeric keys, and the text keys as they are
	ucbor_dec_init(&d, buf, e.len);
	if (!ucddl_print_json(&d, &keys_reading_names, out, NULL))
		return 1;
	putchar('\n');
	return 0;
}
