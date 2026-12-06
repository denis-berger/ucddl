// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// test-msg          unit tests
// test-msg all      messages "all" in hex on stdin. For each: "-", or what the encoder writes after a decoding,
//                   and JSON

#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "ucddl-text.h"
#include "test-msg-gen.h"

// -----------------------------------------------------------------------------

struct text {
	char   s[8192];
	size_t n;
};

static void out(void *ctx, char c)
{
	struct text *t = ctx;

	if (t->n < sizeof(t->s) - 1)
		t->s[t->n++] = c;
}

// -----------------------------------------------------------------------------

static size_t again(const uint8_t *in, size_t len, uint8_t *buf, size_t size)
{
	struct ucbor_dec d;
	struct ucbor_enc e;
	struct t_all a;

	ucbor_dec_init(&d, in, len);
	// The functions of --direct, on the tables
	if (!t_all_dec(&d, &a) || !ucbor_dec_done(&d))
		return 0;

	ucbor_enc_init(&e, buf, size);

	// What was accepted can be encoded, except the content of an unknown command, and a map that only has unknown
	// keys but cannot be empty
	if (t_all_enc(&e, &a))
		return e.len;

	const struct t_set *set = &a.more.set;
	bool unknown = !set->has_k0 && set->k1.p == NULL && !set->has_k2;

	for (uint8_t i = 0; i < a.cmds_n; i++)
		unknown |= a.cmds[i].body.type == UCDDL_UNKNOWN;
	for (uint8_t i = 0; i < a.more.seqs.steps_n; i++)
		unknown |= a.more.seqs.steps[i].type == UCDDL_UNKNOWN;
	CHECK(unknown && e.len == 0);

	return 0;
}

static int lines()
{
	static char line[65536];

	while (fgets(line, sizeof(line), stdin) != NULL) {
		size_t   len = strspn(line, "0123456789abcdef") / 2;
		uint8_t *in  = malloc(len + !len);		// exact size, for ASan
		uint8_t  buf[4096];

		for (size_t i = 0; i < len; i++) {
			unsigned v;

			sscanf(&line[2 * i], "%2x", &v);
			in[i] = v;
		}

		size_t n = again(in, len, buf, sizeof(buf));
		for (size_t i = 0; i < n; i++)
			printf("%02x", buf[i]);

		struct ucbor_dec d;
		static struct text t;

		t = (struct text) { 0 };
		ucbor_dec_init(&d, in, len);
		bool ok = ucddl_print_json(&d, &t_all_names, out, &t);
		printf("%s %s\n", n == 0 ? "-" : "", ok ? t.s : "-");

		free(in);

		// Damaged
		if (n == 0)
			continue;

		for (int i = 0; i < 2000; i++) {
			size_t   cut = rand() % 4 == 0 ? rand() % n : n;
			uint8_t *b   = malloc(cut + !cut);
			uint8_t  buf2[8192];

			memcpy(b, buf, cut);
			for (int k = rand() % 4; k > 0 && cut > 0; k--)
				b[rand() % cut] = rand();

			again(b, cut, buf2, sizeof(buf2));
			ucbor_dec_init(&d, b, cut);
			t.n = 0;
			ucddl_print_json(&d, &t_all_names, out, &t);

			for (int f = UCDDL_TEXT_JSON; f <= UCDDL_TEXT_HEX; f++) {
				ucbor_dec_init_indef(&d, b, cut);
				t.n = 0;
				ucddl_text(&d, i % 2 ? &t_all_names : NULL, f, out, &t);
			}
			free(b);
		}
	}

	return CHECK_RESULT();
}

// -----------------------------------------------------------------------------

static bool enc(const struct ucddl_msg *m, const void *s, const char *want, size_t len)
{
	uint8_t buf[64];
	struct ucbor_enc e;

	ucbor_enc_init(&e, buf, sizeof(buf));

	if (!ucddl_enc(&e, m, s))
		return e.len == 0 && want == NULL;

	return want != NULL && e.len == len && memcmp(buf, want, len) == 0;
}

static struct ucddl_view text(const char *s) { return (struct ucddl_view) { (const uint8_t *)s, strlen(s) }; }

static void test_enc()
{
	CHECK(enc(&t_rec_msg, &(struct t_rec) { .a = 1, .b = -10 }, "\x82\x01\x29", 3));
	CHECK(enc(&t_rec_msg, &(struct t_rec) { .b = 10, .c = text("ab") }, "\x83\x00\x0a\x62" "ab", 6));

	// out of the limits
	CHECK(enc(&t_rec_msg, &(struct t_rec) { .b = 11 }, NULL, 0));
	CHECK(enc(&t_rec_msg, &(struct t_rec) { .b = -11 }, NULL, 0));
	CHECK(enc(&t_rec_msg, &(struct t_rec) { .c = text("abcdef") }, NULL, 0));

	// d without c
	CHECK(enc(&t_rec_msg, &(struct t_rec) { .has_d = true }, NULL, 0));

	// group choice
	CHECK(enc(&t_cmd_msg, &(struct t_cmd) { .id = 1, .body = { .type = 1 } }, "\x83\x01\x01\xf6", 4));
	CHECK(enc(&t_cmd_msg,
			  &(struct t_cmd) { .id = UINT32_MAX, .body = { .type = 3, .range = { 5, 6 } }, .has_expire = true },
			  "\x84\x1a\xff\xff\xff\xff\x03\x82\x05\x06\x00", 11));
	CHECK(enc(&t_cmd_msg, &(struct t_cmd) { .id = 0, .body = { .type = 1 } }, NULL, 0));
	CHECK(enc(&t_cmd_msg, &(struct t_cmd) { .id = 1, .body = { .type = 2 } }, NULL, 0));

	// required text, then too many items
	CHECK(enc(&t_all_msg, &(struct t_all) { .u32 = 1, .list1_n = 1 }, NULL, 0));

	// typed arrays: in little endian, count in the limits
	struct t_waves w = { .k4.type = 2, .k6 = { 1, -2, 3 }, .k6_n = 3 };
	CHECK(enc(&t_waves_msg, &w,
			  "\xa4\x00\xd8\x45\x40\x03\x80\x04\xf4\x06\xd9\x03\xeb\xd8\x4d\x46\x01\x00\xfe\xff\x03\x00", 22));
	w.k6_n = 2;
	CHECK(enc(&t_waves_msg, &w, NULL, 0));
	w.k6_n = 4;
	CHECK(enc(&t_waves_msg, &w, NULL, 0));
	w.k6_n = 3;
	w.k1_n = 4;
	CHECK(enc(&t_waves_msg, &w, NULL, 0));

	// optional groups: the second one is inside the first one
	CHECK(enc(&t_track_msg, &(struct t_track) { .id = 1 }, "\x81\x01", 2));
	CHECK(enc(&t_track_msg, &(struct t_track) { .id = 1, .has_start = true, .end = 2 }, "\x83\x01\x00\x02", 4));
	CHECK(enc(&t_track_msg, &(struct t_track) { .id = 1, .has_start = true, .has_via = true, .via = text("a") },
			  "\x85\x01\x00\x00\x61" "a\xf4", 7));
	CHECK(enc(&t_track_msg, &(struct t_track) { .id = 1, .has_via = true, .via = text("a") }, NULL, 0));
	// via NULL: empty
	CHECK(enc(&t_track_msg, &(struct t_track) { .id = 1, .has_start = true, .has_via = true },
			  "\x85\x01\x00\x00\x60\xf4", 6));

	// a required view that cannot be null: NULL is empty, if its limits allow it
	CHECK(enc(&t_signed_msg, &(struct t_signed) { 0 }, "\x82\x60\x40", 3));
	CHECK(enc(&t_one_msg, &(struct t_one) { 0 }, NULL, 0));

	// at least one, and only some bits
	CHECK(enc(&t_set_msg, &(struct t_set) { 0 }, NULL, 0));
	CHECK(enc(&t_set_msg, &(struct t_set) { .has_k0 = true, .k0 = 1 << T_TEST | 1 << T_RUN },
			  "\xa1\x00\x19\x02\x01", 5));
	CHECK(enc(&t_set_msg, &(struct t_set) { .has_k0 = true, .k0 = 2 }, NULL, 0));
	CHECK(enc(&t_set_msg, &(struct t_set) { .has_k0 = true, .k0 = 1 << 10 }, NULL, 0));

	struct ucbor_dec d;
	struct t_set set;

	ucbor_dec_init(&d, "\xa0", 1);
	CHECK(!ucddl_dec(&d, &t_set_msg, &set));
	ucbor_dec_init(&d, "\xa1\x09\x00", 3);			// unknown key
	CHECK(ucddl_dec(&d, &t_set_msg, &set) && ucbor_dec_done(&d));

	// repeated groups
	struct t_seqs q = { .sig = { .to = text("a"), .data = text("b") }, .low_n = 1, .low = { 7 }, .steps_n = 2,
						.steps = { { .type = 0, .step_on = 3 }, { .type = 1 } } };
	CHECK(enc(&t_seqs_msg, &q, "\x83\x82\x61" "a\x41" "b\x07\x84\x00\x03\x01\xf6", 12));
	q.note_n = 2;
	q.note[0].note_id = -1;
	q.note[1].note_id = -2;
	q.note[1].note_text = text("c");
	CHECK(enc(&t_seqs_msg, &q, "\x86\x82\x61" "a\x41" "b\x07\x20\x21\x61" "c\x84\x00\x03\x01\xf6", 16));
	q.steps_n = 1;
	CHECK(enc(&t_seqs_msg, &q, NULL, 0));
	q.steps_n = 2;
	q.low_n = 0;
	CHECK(enc(&t_seqs_msg, &q, NULL, 0));

	// optional fields that need another one
	struct t_deep p = { .k0 = { .e10 = -1, .m = 5 } };
	CHECK(enc(&t_deep_msg, &p, "\xa2\x00\xc4\x82\x20\x05\x07\xa0", 8));
	p.k2 = text("a");
	CHECK(enc(&t_deep_msg, &p, NULL, 0));
	p.has_k1 = true;
	CHECK(enc(&t_deep_msg, &p, "\xa4\x00\xc4\x82\x20\x05\x01\xf4\x02\x61" "a\x07\xa0", 13));
	p.has_k5 = true;
	CHECK(enc(&t_deep_msg, &p, NULL, 0));
	p.has_k5 = false;
	p.has_k1 = false;
	p.k2 = (struct ucddl_view) { 0 };
	p.k6_n = 1;
	CHECK(enc(&t_deep_msg, &p, NULL, 0));

	// no room: nothing added
	for (size_t size = 0; size < 6; size++) {
		uint8_t *b = malloc(size + !size);
		struct ucbor_enc e;

		ucbor_enc_init(&e, b, size);
		CHECK(!ucddl_enc(&e, &t_rec_msg, &(struct t_rec) { .c = text("ab") }) && e.len == 0);
		free(b);
	}
}

// -----------------------------------------------------------------------------

static void test_cmd()
{
	struct ucbor_dec d;
	struct t_cmd c;

	// Content wrong or unknown: the id can be used
	ucbor_dec_init(&d, "\x84\x07\x03\x81\x05\x09", 6);
	CHECK(ucddl_dec(&d, &t_cmd_msg, &c) && ucbor_dec_done(&d));
	CHECK(c.id == 7 && c.body.type == UCDDL_UNKNOWN && c.has_expire && c.expire == 9);

	ucbor_dec_init(&d, "\x83\x07\x18\x63\x80", 5);
	CHECK(ucddl_dec(&d, &t_cmd_msg, &c) && c.body.type == UCDDL_UNKNOWN && !c.has_expire);

	// Type without content
	ucbor_dec_init(&d, "\x82\x07\x01", 3);
	CHECK(!ucddl_dec(&d, &t_cmd_msg, &c));
}

// -----------------------------------------------------------------------------

static bool json(const char *cbor, size_t len, const char *want)
{
	struct ucbor_dec d;
	struct text t = { 0 };

	ucbor_dec_init(&d, cbor, len);

	return ucddl_print_json(&d, NULL, out, &t) == (want != NULL) && (want == NULL || strcmp(t.s, want) == 0);
}

static void test_json()
{
	CHECK(json("\x1b\xff\xff\xff\xff\xff\xff\xff\xff", 9, "18446744073709551615"));
	CHECK(json("\x3a\x7f\xff\xff\xff", 5, "-2147483648"));
	CHECK(json("\x3b\x7f\xff\xff\xff\xff\xff\xff\xff", 9, "-9223372036854775808"));
	CHECK(json("\x3b\x80\0\0\0\0\0\0\0", 9, NULL));
	CHECK(json("\xc1\xd8\x18\x05", 4, "5"));
	CHECK(json("\x64\"\\\n\x01", 5, "\"\\\"\\\\\\u000a\\u0001\""));
	CHECK(json("\xf9\x3c\x00", 3, "\"f93c00\""));
	CHECK(json("\xa2\x01\x02\x20\xf5", 5, "{\"1\":2,\"-1\":true}"));
	CHECK(json("\x80", 1, "[]"));
	CHECK(json("\x81", 1, NULL));
	CHECK(json("", 0, NULL));

	// 16 levels
	char deep[40];
	memset(deep, 0x81, sizeof(deep));
	deep[39] = 0;
	CHECK(json(deep, sizeof(deep), NULL));
	CHECK(json(deep + 40 - 17, 17, "[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]"));
}

// -----------------------------------------------------------------------------

static bool print(const char *cbor, size_t len, enum ucddl_text_form form, const char *want)
{
	struct ucbor_dec d;
	struct text t = { 0 };

	ucbor_dec_init_indef(&d, cbor, len);

	return ucddl_text(&d, NULL, form, out, &t) == (want != NULL) && (want == NULL || strcmp(t.s, want) == 0);
}

#define MSG "\xa3\x01\x82\x02\xf9\x3e\x00\x63k-1\x43\x0a\x1b\x2c\x82\x01\x02\xc1\xa1\x61x\xf7"

static void test_text()
{
	CHECK(print(MSG, sizeof(MSG) - 1, UCDDL_TEXT_LINE, "{1: [2, 1.5], k-1: h'0a1b2c', [1, 2]: 1({x: undefined})}"));
	CHECK(print(MSG, sizeof(MSG) - 1, UCDDL_TEXT_YAML, "1: [2, 1.5]\nk-1: h'0a1b2c'\n[1, 2]: !1 {x: undefined}"));
	CHECK(print(MSG, sizeof(MSG) - 1, UCDDL_TEXT_EDN,
			   "{\n  1: [2, 1.5],\n  \"k-1\": h'0a1b2c',\n  [1, 2]: 1({\"x\": undefined})\n}"));
	CHECK(print("\x9f\x01\xbf\x61\x61\x80\xff\xff", 8, UCDDL_TEXT_HEX,
			   "9f                              # array(*)\n"
			   "  01                            # unsigned(1)\n"
			   "  bf                            # map(*)\n"
			   "    61                          # text(1) \"a\"\n"
			   "      61\n"
			   "    80                          # array(0)\n"
			   "    ff                          # break\n"
			   "  ff                            # break"));
	CHECK(print("\x82\xa1\x01\x81\x81\x02\x80", 7, UCDDL_TEXT_YAML, "- 1:\n    - [2]\n- []"));
	CHECK(print("\x83\xfa\x7f\x80\0\0\xf9\x7e\0\x20", 10, UCDDL_TEXT_YAML, "- .inf\n- .nan\n- -1"));
	CHECK(print("\x82\xfa\x7f\x80\0\0\xf0", 7, UCDDL_TEXT_EDN, "[\n  Infinity,\n  simple(16)\n]"));
	CHECK(print("\x63\x61\x62", 3, UCDDL_TEXT_HEX, NULL));
}

// -----------------------------------------------------------------------------

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "all") == 0)
		return lines();

	test_enc();
	test_cmd();
	test_json();
	test_text();

	return CHECK_RESULT();
}
