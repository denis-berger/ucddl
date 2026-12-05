// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <stdio.h>

#include "tree-msg.h"
#include "ucddl-text.h"

// -----------------------------------------------------------------------------

static void out(void *ctx, char c)
{
	putchar(c);
}

// -----------------------------------------------------------------------------
// The program's own structures: the encoder follows the pointers, without a limit
#define VIEW(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static const struct tree_entry wifi    = { .title = VIEW("Wi-Fi") };
static const struct tree_entry radio   = { .title = VIEW("Radio") };
static const struct tree_entry network = {
	.title   = VIEW("Network"),
	.below   = { &wifi, &radio },
	.below_n = 2,
};
static const struct tree_entry about   = { .title = VIEW("About") };
static const struct tree_entry menu    = {
	.title   = VIEW("Settings"),
	.below   = { &network, &about },
	.below_n = 2,
};

// -----------------------------------------------------------------------------

static void put(const struct tree_entry *t, int level)
{
	printf("%*s%.*s\n", 2 * level, "", (int)t->title.len, (const char *)t->title.p);

	for (int i = 0; i < t->below_n; i++)
		put(t->below[i], level + 1);
}

// -----------------------------------------------------------------------------

static uint64_t mem[32];

static bool decode(const uint8_t *buf, size_t len, struct tree_entry *t, size_t size, uint8_t depth)
{
	struct ucbor_dec d;

	ucbor_dec_init(&d, buf, len);
	ucbor_dec_mem(&d, mem, size, depth);

	bool ok = ucddl_dec(&d, &tree_entry_msg, t) && ucbor_dec_done(&d);

	if (ok)
		printf("memory used: %zu of %zu bytes\n", (size_t)(d.mem - (uint8_t *)mem), size);

	return ok;
}

// -----------------------------------------------------------------------------

int main()
{
	uint8_t          buf[128];
	struct ucbor_dec d;
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));

	if (!ucddl_enc(&e, &tree_entry_msg, &menu))
		return 1;

	printf("CBOR, %zu bytes\n", e.len);

	// The structures stay in mem as long as the result is used. Nothing to free: the next message uses mem again
	struct tree_entry t;

	if (!decode(buf, e.len, &t, sizeof(mem), 2)) {
		puts("refused");
		return 1;
	}

	put(&t, 0);

	ucbor_dec_init(&d, buf, e.len);
	if (!ucddl_print_json(&d, &tree_entry_names, out, NULL))
		return 1;

	putchar('\n');

	printf("depth 1: %s\n", decode(buf, e.len, &t, sizeof(mem), 1) ? "accepted" : "refused");
	printf("memory for 3 entries: %s\n",
		   decode(buf, e.len, &t, 3 * sizeof(struct tree_entry), 2) ? "accepted" : "refused");

	return 0;
}
