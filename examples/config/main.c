// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// Decodes a configuration sent by a server, with the options of config.options: defaults, arrays of a fixed size,
// a secret in the JSON.

#include <stdio.h>

#include "config-msg.h"
#include "ucddl-text.h"

// {0: "lab-3", 2: 2, 3: [1, 2, 5], 4: {1: [0, 1], 2: [7]}, 5: ["home", "secret-pw"], 9: "later"}
// No key 1: every has its default. Key 9 is not in the CDDL: skipped.
static const uint8_t msg[] = {
	0xa6, 0x00, 0x65, 0x6c, 0x61, 0x62, 0x2d, 0x33, 0x02, 0x02, 0x03, 0x83, 0x01, 0x02, 0x05, 0x04,
	0xa2, 0x01, 0x82, 0x00, 0x01, 0x02, 0x81, 0x07, 0x05, 0x82, 0x64, 0x68, 0x6f, 0x6d, 0x65, 0x69,
	0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2d, 0x70, 0x77, 0x09, 0x65, 0x6c, 0x61, 0x74, 0x65, 0x72,
};

static void out(void *ctx, char c)
{
	putchar(c);
}

int main()
{
	struct cfg_config c;
	struct ucbor_dec  d;

	ucbor_dec_init(&d, msg, sizeof(msg));
	if (!ucddl_dec(&d, &cfg_config_msg, &c) || !ucbor_dec_done(&d)) {
		puts("wrong configuration");
		return 1;
	}

	printf("name %.*s, every %u s, mode %s\n", (int)c.name.len, (const char *)c.name.p, (unsigned)c.every,
	       c.mode == CFG_MODE_OFF ? "off" : c.mode == CFG_MODE_ECO ? "eco" : "full");
	printf("inputs");
	for (int i = 0; i < c.inputs_n; i++)
		printf(" %u", c.inputs[i]);
	putchar('\n');
	for (int i = 0; i < c.groups_n; i++) {
		printf("group %u:", c.groups[i].key);
		for (int j = 0; j < c.groups[i].value_n; j++)
			printf(" %u", c.groups[i].value[j]);
		putchar('\n');
	}
	if (c.has_wifi)
		printf("wifi %.*s\n", (int)c.wifi.ssid.len, (const char *)c.wifi.ssid.p);

	// The password is "***": secret in the CDDL. Key 9 has no name: printed with its number
	ucbor_dec_init(&d, msg, sizeof(msg));
	if (!ucddl_print_json(&d, &cfg_config_names, out, NULL))
		return 1;
	putchar('\n');

	// The encoder leaves out a field that has its default, and refuses a value out of the limits of the CDDL
	uint8_t          buf[64];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));
	printf("encoded again: %zu bytes, without key 9\n", ucddl_enc(&e, &cfg_config_msg, &c) ? e.len : 0);
	c.every = 10;
	ucbor_enc_init(&e, buf, sizeof(buf));
	printf("every 10 s: %s\n", ucddl_enc(&e, &cfg_config_msg, &c) ? "encoded" : "refused, below 60");
	return 0;
}
