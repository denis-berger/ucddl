// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "ucbor.h"

// -----------------------------------------------------------------------------

#define N_ELEM(a)	(sizeof(a) / sizeof((a)[0]))

#define MUTATIONS	200000

// -----------------------------------------------------------------------------

static size_t unhex(const char *s, uint8_t *out)
{
	size_t   n = 0;
	unsigned b;

	for (; sscanf(s, "%2x", &b) == 1; s += 2)
		out[n++] = b;

	return n;
}

static bool enc_is(const struct ucbor_enc *e, const char *hex)
{
	uint8_t b[64];
	size_t  n = unhex(hex, b);

	return ucbor_enc_ok(e) && e->len == n && memcmp(e->buf, b, n) == 0;
}

// Exact size on the heap: ASan sees any read past the end
static uint8_t *heap_copy(const uint8_t *b, size_t n)
{
	uint8_t *p = malloc(n ? n : 1);

	if (p == NULL)
		abort();

	if (n > 0)
		memcpy(p, b, n);

	return p;
}

// -----------------------------------------------------------------------------
// RFC 8949, appendix A

static void test_ints()
{
	static const struct {
		int64_t     v;
		const char *hex;
	} t[] = {
		{0, "00"}, {1, "01"}, {10, "0a"}, {23, "17"}, {24, "1818"}, {25, "1819"}, {100, "1864"},
		{255, "18ff"}, {256, "190100"}, {1000, "1903e8"}, {65535, "19ffff"}, {65536, "1a00010000"},
		{1000000, "1a000f4240"}, {INT32_MAX, "1a7fffffff"}, {UINT32_MAX, "1affffffff"},
		{4294967296, "1b0000000100000000"}, {1000000000000, "1b000000e8d4a51000"},
		{-1, "20"}, {-10, "29"}, {-24, "37"}, {-25, "3818"}, {-100, "3863"}, {-1000, "3903e7"},
		{INT32_MIN, "3a7fffffff"}, {(int64_t)INT32_MIN - 1, "3a80000000"},
		{INT64_MIN, "3b7fffffffffffffff"},
	};

	for (size_t i = 0; i < N_ELEM(t); i++) {
		uint8_t          b[16];
		struct ucbor_enc e;
		struct ucbor_dec d;
		int64_t          v = t[i].v;

		ucbor_enc_init(&e, b, sizeof(b));
		ucbor_enc_int(&e, v);
		CHECK(enc_is(&e, t[i].hex));

		ucbor_dec_init(&d, b, e.len);
		CHECK(ucbor_dec_type(&d) == (v < 0 ? UCBOR_NINT : UCBOR_UINT));
		CHECK(ucbor_dec_u64(&d) == (v < 0 ? 0 : (uint64_t)v) && ucbor_dec_done(&d) == (v >= 0));

		bool fits = v >= INT32_MIN && v <= INT32_MAX;

		ucbor_dec_init(&d, b, e.len);
		CHECK(ucbor_dec_i32(&d, INT32_MIN, INT32_MAX) == (fits ? v : 0) && ucbor_dec_done(&d) == fits);

		fits = v >= 0 && v <= UINT32_MAX;

		ucbor_dec_init(&d, b, e.len);
		CHECK(ucbor_dec_u32(&d, UINT32_MAX) == (fits ? v : 0) && ucbor_dec_done(&d) == fits);
	}

	uint8_t          b[16];
	struct ucbor_enc e;
	struct ucbor_dec d;

	ucbor_enc_init(&e, b, sizeof(b));
	ucbor_enc_uint(&e, UINT64_MAX);
	CHECK(enc_is(&e, "1bffffffffffffffff"));
	ucbor_dec_init(&d, b, e.len);
	CHECK(ucbor_dec_u64(&d) == UINT64_MAX && ucbor_dec_done(&d));
}

// -----------------------------------------------------------------------------

static void test_ranges()
{
	struct ucbor_dec d;

	ucbor_dec_init(&d, "\x0a", 1);
	CHECK(ucbor_dec_u32(&d, 10) == 10 && ucbor_dec_ok(&d));
	ucbor_dec_init(&d, "\x0a", 1);
	CHECK(ucbor_dec_u32(&d, 9) == 0 && !ucbor_dec_ok(&d));

	ucbor_dec_init(&d, "\x29", 1);
	CHECK(ucbor_dec_i32(&d, -10, 0) == -10 && ucbor_dec_ok(&d));
	ucbor_dec_init(&d, "\x29", 1);
	CHECK(ucbor_dec_i32(&d, -9, 0) == 0 && !ucbor_dec_ok(&d));
}

// -----------------------------------------------------------------------------

static void test_keys()
{
	struct ucbor_dec d;
	uint32_t         seen = 0;

	// Unsigned: a known key twice fails, another twice does not
	ucbor_dec_init(&d, "\x01\x02\x01", 3);
	CHECK(ucbor_dec_key(&d, &seen, 0x6) == 1 && ucbor_dec_key(&d, &seen, 0x6) == 2);
	CHECK(seen == 0x6 && ucbor_dec_ok(&d));
	CHECK(ucbor_dec_key(&d, &seen, 0x6) == 1 && !ucbor_dec_ok(&d));
	seen = 0;
	ucbor_dec_init(&d, "\x01\x01\x18\x28\x18\x28", 6);
	CHECK(ucbor_dec_key(&d, &seen, 0x4) == 1 && ucbor_dec_key(&d, &seen, 0x4) == 1 && seen == 0);
	CHECK(ucbor_dec_key(&d, &seen, 0xffffffff) == 40 && ucbor_dec_key(&d, &seen, 0xffffffff) == 40);
	CHECK(ucbor_dec_done(&d));

	// Other keys skipped
	ucbor_dec_init(&d, "\x61x\x20\x1a\xff\xff\xff\xff\x1a\xff\xff\xff\xfe"
					   "\x1b\x00\x00\x00\x01\x00\x00\x00\x00\x05", 23);
	CHECK(ucbor_dec_key(&d, &seen, 0) == UINT32_MAX && ucbor_dec_key(&d, &seen, 0) == UINT32_MAX);
	CHECK(ucbor_dec_key(&d, &seen, 0) == UINT32_MAX && ucbor_dec_key(&d, &seen, 0) == UINT32_MAX - 1);
	CHECK(ucbor_dec_key(&d, &seen, 0) == UINT32_MAX && ucbor_dec_key(&d, &seen, 0) == 5 && ucbor_dec_done(&d));

	// Integers: the bit of a key is key - base
	seen = 0;
	ucbor_dec_init(&d, "\x21\x20\x00\x21", 4);
	CHECK(ucbor_dec_ikey(&d, &seen, 0x3, -2) == -2 && ucbor_dec_ikey(&d, &seen, 0x3, -2) == -1 && seen == 0x3);
	CHECK(ucbor_dec_ikey(&d, &seen, 0x3, -2) == 0 && seen == 0x3 && ucbor_dec_ok(&d));
	CHECK(ucbor_dec_ikey(&d, &seen, 0x3, -2) == -2 && !ucbor_dec_ok(&d));
	seen = 0;
	ucbor_dec_init(&d, "\x20\x20\x18\x20\x18\x20", 6);
	CHECK(ucbor_dec_ikey(&d, &seen, 0xffffffff, 0) == -1 && ucbor_dec_ikey(&d, &seen, 0xffffffff, 0) == -1);
	CHECK(ucbor_dec_ikey(&d, &seen, 0xffffffff, 0) == 32 && ucbor_dec_ikey(&d, &seen, 0xffffffff, 0) == 32);
	CHECK(seen == 0 && ucbor_dec_done(&d));

	// INT32_MIN for any other key
	ucbor_dec_init(&d, "\x61x\x1a\x7f\xff\xff\xff\x1a\x80\x00\x00\x00"
					   "\x3a\x7f\xff\xff\xfe\x3a\x7f\xff\xff\xff\xf5\x05", 24);
	CHECK(ucbor_dec_ikey(&d, &seen, 0, 0) == INT32_MIN && ucbor_dec_ikey(&d, &seen, 0, 0) == INT32_MAX);
	CHECK(ucbor_dec_ikey(&d, &seen, 0, 0) == INT32_MIN && ucbor_dec_ikey(&d, &seen, 0, 0) == INT32_MIN + 1);
	CHECK(ucbor_dec_ikey(&d, &seen, 0, 0) == INT32_MIN && ucbor_dec_ikey(&d, &seen, 0, 0) == INT32_MIN);
	CHECK(ucbor_dec_ikey(&d, &seen, 0, 0) == 5 && ucbor_dec_done(&d));
}

static void test_byte()
{
	struct ucbor_enc e;
	uint8_t          b[2];

	ucbor_enc_init(&e, b, sizeof(b));
	ucbor_enc_byte(&e, 0xf5);
	ucbor_enc_byte(&e, 0x21);
	CHECK(enc_is(&e, "f521"));
	ucbor_enc_byte(&e, 0x00);
	CHECK(!ucbor_enc_ok(&e) && e.len == 3);
}

// -----------------------------------------------------------------------------

static void test_others()
{
	uint8_t          b[64];
	struct ucbor_enc e;
	struct ucbor_dec d;
	size_t           n;
	const void      *s;

	ucbor_enc_init(&e, b, sizeof(b));
	ucbor_enc_map(&e, 2);
	ucbor_enc_uint(&e, 1);
	ucbor_enc_array(&e, 3);
	ucbor_enc_bool(&e, false);
	ucbor_enc_bool(&e, true);
	ucbor_enc_null(&e);
	ucbor_enc_tstr(&e, "IETF");
	ucbor_enc_bstr(&e, "\x01\x02\x03\x04", 4);
	CHECK(enc_is(&e, "a20183f4f5f664494554464401020304"));

	ucbor_dec_init(&d, b, e.len);
	CHECK(ucbor_dec_type(&d) == UCBOR_MAP && ucbor_dec_map(&d) == 2);
	CHECK(ucbor_dec_u32(&d, 9) == 1);
	CHECK(ucbor_dec_type(&d) == UCBOR_ARRAY && ucbor_dec_array(&d) == 3);
	CHECK(ucbor_dec_type(&d) == UCBOR_BOOL && !ucbor_dec_bool(&d));
	CHECK(ucbor_dec_bool(&d));
	CHECK(ucbor_dec_type(&d) == UCBOR_NULL);
	ucbor_dec_null(&d);
	CHECK(ucbor_dec_type(&d) == UCBOR_TSTR);
	s = ucbor_dec_tstr(&d, &n);
	CHECK(n == 4 && s != NULL && memcmp(s, "IETF", 4) == 0);
	CHECK(ucbor_dec_type(&d) == UCBOR_BSTR);
	s = ucbor_dec_bstr(&d, &n);
	CHECK(n == 4 && s != NULL && memcmp(s, "\x01\x02\x03\x04", 4) == 0);
	CHECK(ucbor_dec_done(&d) && ucbor_dec_type(&d) == UCBOR_END);

	// Sticky error
	CHECK(ucbor_dec_u32(&d, 9) == 0 && !ucbor_dec_ok(&d) && ucbor_dec_type(&d) == UCBOR_ERR);

	ucbor_dec_init(&d, b, e.len);
	CHECK(ucbor_dec_tstr(&d, &n) == NULL && n == 0);
	CHECK(ucbor_dec_map(&d) == 0 && !ucbor_dec_ok(&d));

	// indefinite lengths
	uint8_t stream[8];
	struct ucbor_enc i;

	ucbor_enc_init(&i, stream, sizeof(stream));
	ucbor_enc_indef(&i, UCBOR_MAP);
	ucbor_enc_uint(&i, 1);
	ucbor_enc_indef(&i, UCBOR_ARRAY);
	ucbor_enc_break(&i);
	ucbor_enc_break(&i);
	CHECK(i.len == 5 && memcmp(stream, "\xbf\x01\x9f\xff\xff", 5) == 0);

	ucbor_dec_init(&d, stream, i.len);
	CHECK(ucbor_dec_map(&d) == 0 && !ucbor_dec_ok(&d));
	ucbor_dec_init_indef(&d, stream, i.len);
	CHECK(ucbor_dec_map(&d) == 1 && ucbor_dec_u64(&d) == 1 && ucbor_dec_array(&d) == 0);
	ucbor_dec_close(&d);
	CHECK(ucbor_dec_ok(&d) && !ucbor_dec_done(&d));
	ucbor_dec_close(&d);
	CHECK(ucbor_dec_done(&d));
	ucbor_dec_init_indef(&d, "\x9f\x18", 2);		// not complete
	CHECK(ucbor_dec_array(&d) == 0 && !ucbor_dec_ok(&d));

	ucbor_dec_init(&d, "", 0);
	CHECK(ucbor_dec_done(&d) && ucbor_dec_type(&d) == UCBOR_END);
}

// -----------------------------------------------------------------------------

static void test_open()
{
	static const uint8_t counts[] = {0, 1, 23, 24, 255};

	for (size_t i = 0; i < N_ELEM(counts); i++) {
		uint8_t          b[300], ref[300];
		struct ucbor_enc e, r;
		uint8_t          n = counts[i];

		ucbor_enc_init(&e, b, sizeof(b));
		ucbor_enc_init(&r, ref, sizeof(ref));

		size_t at = ucbor_enc_open(&e, UCBOR_ARRAY);

		ucbor_enc_array(&r, n);
		for (int k = 0; k < n; k++) {
			ucbor_enc_uint(&e, k % 24);
			ucbor_enc_uint(&r, k % 24);
		}

		ucbor_enc_close(&e, at, n);
		CHECK(ucbor_enc_ok(&e) && e.len == r.len && memcmp(b, ref, r.len) == 0);
	}

	// Nested, as a request with its rows
	uint8_t          b[32];
	struct ucbor_enc e;

	ucbor_enc_init(&e, b, sizeof(b));

	size_t map = ucbor_enc_open(&e, UCBOR_MAP);

	ucbor_enc_uint(&e, 2);

	size_t rows = ucbor_enc_open(&e, UCBOR_ARRAY);

	ucbor_enc_uint(&e, 7);
	ucbor_enc_close(&e, rows, 1);
	ucbor_enc_close(&e, map, 1);
	CHECK(enc_is(&e, "a1028107"));
}

// -----------------------------------------------------------------------------

static void test_overflow()
{
	uint8_t          b[8];
	struct ucbor_enc e;

	// Length only
	ucbor_enc_init(&e, NULL, 0);
	ucbor_enc_tstr(&e, "IETF");
	ucbor_enc_null(&e);
	CHECK(!ucbor_enc_ok(&e) && e.len == 6);

	// Builder: items until one does not fit, then back
	memset(b, 0xee, sizeof(b));
	ucbor_enc_init(&e, b, 7);

	size_t  at = ucbor_enc_open(&e, UCBOR_ARRAY);
	uint8_t n  = 0;

	for (;;) {
		size_t mark = e.len;

		ucbor_enc_uint(&e, 1000);
		if (!ucbor_enc_ok(&e)) {
			ucbor_enc_rewind(&e, mark);
			break;
		}
		n++;
	}

	ucbor_enc_close(&e, at, n);
	CHECK(n == 1 && enc_is(&e, "811903e8") && b[7] == 0xee);

	// Missing by 1 byte: close must not make it look complete
	ucbor_enc_init(&e, b, 4);
	at = ucbor_enc_open(&e, UCBOR_ARRAY);
	ucbor_enc_uint(&e, 1000);
	ucbor_enc_close(&e, at, 1);
	CHECK(!ucbor_enc_ok(&e));

	// Nothing more is written after an item that did not fit
	memset(b, 0xee, sizeof(b));
	ucbor_enc_init(&e, b, 4);
	ucbor_enc_tstr(&e, "IETF");
	ucbor_enc_null(&e);
	CHECK(!ucbor_enc_ok(&e) && b[0] == 0x64 && b[1] == 0xee && b[4] == 0xee);
}

// -----------------------------------------------------------------------------

static bool skips(const char *hex)
{
	uint8_t          b[64];
	size_t           n = unhex(hex, b);
	uint8_t         *p = heap_copy(b, n);
	struct ucbor_dec d;

	ucbor_dec_init(&d, p, n);
	ucbor_dec_skip(&d);

	bool done = ucbor_dec_done(&d);

	free(p);

	return done;
}

static void test_skip()
{
	static const char *const good[] = {
		"00", "3bffffffffffffffff", "f4", "f6", "f7", "f8ff", "f93e00", "fa47c35000", "fb3ff199999999999a",
		"40", "4401020304", "60", "80", "a0", "83010203", "8301820203820405", "a201020304",
		"a26161016162820203", "c11a514b67b0", "c1c1c100", "818181818180",
	};
	static const char *const bad[] = {
		"", "18", "1900", "1b00000000000000", "41", "6261", "81", "8201", "a1", "a101", "c1", "f8", "f81f",
		"f93e", "9a0000ffff00", "5bffffffffffffffff", "9bffffffffffffffff", "bbffffffffffffffff", "bb8000000000000000",
		"1c", "1d", "1e", "1f", "fc", "ff",
		"9fff", "bfff", "5f42010243030405ff", "0000", "8281",
	};

	for (size_t i = 0; i < N_ELEM(good); i++)
		if (!skips(good[i])) {
			printf("skip %s\n", good[i]);
			CHECK(false);
		}

	for (size_t i = 0; i < N_ELEM(bad); i++)
		if (skips(bad[i])) {
			printf("skip %s accepted\n", bad[i]);
			CHECK(false);
		}

	// Deep nesting: no recursion
	static uint8_t deep[100000];

	struct ucbor_dec d;

	memset(deep, 0x81, sizeof(deep) - 1);
	deep[sizeof(deep) - 1] = 0x80;
	ucbor_dec_init(&d, deep, sizeof(deep));
	ucbor_dec_skip(&d);
	CHECK(ucbor_dec_done(&d));
}

// -----------------------------------------------------------------------------

// Reads everything with the typed functions, the choice being made on the type
static void walk(struct ucbor_dec *d, int depth)
{
	size_t n;

	switch (ucbor_dec_type(d)) {
	case UCBOR_UINT:
		ucbor_dec_u64(d);
		break;
	case UCBOR_NINT:
		ucbor_dec_i32(d, INT32_MIN, INT32_MAX);
		break;
	case UCBOR_BSTR: {
		const uint8_t   *s = ucbor_dec_bstr(d, &n);
		volatile uint8_t sum = 0;

		for (size_t i = 0; s != NULL && i < n; i++)
			sum += s[i];
		break;
	}
	case UCBOR_TSTR:
		ucbor_dec_tstr(d, &n);
		break;
	case UCBOR_ARRAY:
	case UCBOR_MAP:
		if (depth > 8) {
			ucbor_dec_skip(d);
			break;
		}
		n = ucbor_dec_type(d) == UCBOR_MAP ? 2 * ucbor_dec_map(d) : ucbor_dec_array(d);
		while (n-- > 0 && ucbor_dec_ok(d))
			walk(d, depth + 1);
		break;
	case UCBOR_BOOL:
		ucbor_dec_bool(d);
		break;
	case UCBOR_NULL:
		ucbor_dec_null(d);
		break;
	case UCBOR_END:
		ucbor_dec_fail(d);
		break;
	default:
		ucbor_dec_skip(d);
		break;
	}
}

// Truncated and damaged replies: no crash, no read out of the buffer
static void test_mutations()
{
	static const char reply[] =
		"a600192f0e011b0000019f9a5a2b1a0618b40248b71e04d9a2c63f1003a500190e10011954600283010203"
		"03a200f501f504a10183010203048184190174008219"
		"2ecc192ed11a6a6d7a00";
	uint8_t          ref[128];
	size_t           n = unhex(reply, ref);
	struct ucbor_dec d;

	ucbor_dec_init(&d, ref, n);
	walk(&d, 0);
	CHECK(ucbor_dec_done(&d));

	for (size_t len = 0; len < n; len++) {
		uint8_t *p = heap_copy(ref, len);

		ucbor_dec_init(&d, p, len);
		walk(&d, 0);
		CHECK(!ucbor_dec_ok(&d));
		ucbor_dec_init(&d, p, len);
		ucbor_dec_skip(&d);
		CHECK(!ucbor_dec_ok(&d));
		free(p);
	}

	srand(1);

	for (int i = 0; i < MUTATIONS; i++) {
		size_t   len = 1 + rand() % n;
		uint8_t *p   = heap_copy(ref, len);

		for (int k = 1 + rand() % 4; k > 0; k--)
			p[rand() % len] = rand();

		ucbor_dec_init(&d, p, len);
		walk(&d, 0);
		ucbor_dec_init(&d, p, len);
		ucbor_dec_skip(&d);
		free(p);
	}
}

// -----------------------------------------------------------------------------

int main()
{
	test_ints();
	test_ranges();
	test_keys();
	test_byte();
	test_others();
	test_open();
	test_overflow();
	test_skip();
	test_mutations();

	return CHECK_RESULT();
}
