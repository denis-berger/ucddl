# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Indefinite lengths, against cbor2. Same needs as test_ucddl.py."""
import random
import subprocess

import cbor2
import pytest

from test_public import SENML, SENML_OPTIONS, program
from test_random import CORE, HERE, indefinite

MAIN = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ucddl-text.h"

static size_t read(const char *hex, uint8_t **b)
{
	size_t n = strspn(hex, "0123456789abcdef") / 2;

	*b = malloc(n + !n);		// exact size, for ASan
	for (size_t i = 0; i < n; i++) {
		unsigned v;

		sscanf(&hex[2 * i], "%2x", &v);
		(*b)[i] = v;
	}

	return n;
}

struct text {
	char   s[1 << 20];
	size_t n;
};

static void out(void *ctx, char c)
{
	struct text *t = ctx;

	t->s[t->n++] = c;
}

// The decoder for indefinite lengths against the other one. Returns true if it can give a JSON, so without chunks.
static bool same(const uint8_t *in, size_t len, const uint8_t *def, size_t n, bool json)
{
	static struct text a, b;
	struct ucbor_dec d, e;

	ucbor_dec_init_indef(&d, in, len);
	while (ucbor_dec_ok(&d) && !ucbor_dec_done(&d))
		ucbor_dec_skip(&d);
	if (!ucbor_dec_ok(&d))
		abort();

	ucbor_dec_init_indef(&d, in, len);
	ucbor_dec_init(&e, def, n);
	a.n = b.n = 0;
	while (json && !ucbor_dec_done(&d)) {
		if (!ucddl_print_json(&d, NULL, out, &a))
			return false;
		if (!ucddl_print_json(&e, NULL, out, &b) || a.n != b.n || memcmp(a.s, b.s, a.n) != 0)
			abort();
	}
	if (json && !ucbor_dec_done(&e))
		abort();

	return true;
}

int main(void)
{
	static char line[1 << 20];

	while (fgets(line, sizeof(line), stdin) != NULL) {
		uint8_t *in, *b, *c;
		size_t   len = read(line, &in), n;

		b = malloc(len + !len);
		memcpy(b, in, len);
		n = ucbor_definite(b, len);

		for (size_t i = 0; i < n; i++)
			printf("%02x", b[i]);
		puts(n == 0 ? "-" : same(in, len, b, n, true) ? " json" : "");
		free(b);

		// Damaged: what is accepted is CBOR, and does not change the second time
		for (int i = 0; i < 50 && len > 0; i++) {
			struct ucbor_dec d;

			b = malloc(len);
			memcpy(b, in, len);
			size_t  at = rand() % len;
			uint8_t v  = rand() % 4 ? rand() : 0xff;
			b[at] = v;
			n = ucbor_definite(b, len);
			if (n > len)
				abort();
			if (n > 0) {
				c = malloc(len);
				memcpy(c, in, len);
				c[at] = v;
				same(c, len, b, n, false);		// a key can be an array: in hexadecimal in the JSON
				free(c);
			}
			ucbor_dec_init(&d, b, n);
			while (ucbor_dec_ok(&d) && !ucbor_dec_done(&d))
				ucbor_dec_skip(&d);
			c = malloc(n + !n);
			memcpy(c, b, n);
			if (!ucbor_dec_ok(&d) || ucbor_definite(b, n) != n || memcmp(b, c, n) != 0)
				abort();
			free(b);
			free(c);
		}
		free(in);
	}

	return 0;
}
"""


@pytest.fixture(scope="module")
def definite(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("definite")
    (tmp / "main.c").write_text(MAIN)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", f"-I{CORE}",
                    "-o", tmp / "x", tmp / "main.c", *CORE.glob("*.c")], check=True)

    def run(*messages):
        r = subprocess.run([tmp / "x"], input="".join(m.hex() + "\n" for m in messages), capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-3000:]
        run.json = r.stdout.count(" json")
        return [None if x == "-" else bytes.fromhex(x.split()[0]) for x in r.stdout.splitlines()]
    return run


def value(r, depth=0):
    match r.randrange(9 if depth < 5 else 5):
        case 0:
            return r.choice([0, 23, 24, -1, -500, 2**40])
        case 1:
            return r.choice([True, None, 1.5])
        case 2 | 3:
            return bytes(r.choice([0, 1, 23, 24, 30, 255, 256, 300]))
        case 4:
            return "é" * r.choice([0, 1, 11, 12, 130])
        case 5:
            return cbor2.CBORTag(r.choice([40, 70000]), value(r, depth + 1))
        case 6:
            return {k: value(r, depth + 1) for k in range(r.choice([0, 1, 3, 25]) if depth else 3)}
    return [value(r, depth + 1) for _ in range(r.choice([0, 1, 2, 24, 40]) if depth < 2 else r.randrange(3))]


def test_random(definite):
    r = random.Random(1)
    values = [[value(r) for _ in range(r.choice([1, 1, 2]))] for _ in range(400)]
    data = [b"".join(indefinite(r, x, chance) for x in v) for v in values for chance in [r.choice([0, .3, 1])]]
    assert sum(len(d) > 300 for d in data) > 50
    for v, d, out in zip(values, data, definite(*data)):
        assert out == b"".join(map(cbor2.dumps, v)), d.hex()
    assert definite.json > 100


def test_counts(definite):
    """One more byte for the count from 24 items, 2 from 256: only if there is place."""
    r = random.Random(2)
    array = lambda n: indefinite(r, [1] * n, 1)         # noqa: E731
    good = [[1] * n for n in (0, 23, 24, 255)] + [dict.fromkeys(range(n)) for n in (23, 24, 255)]
    assert definite(*(indefinite(r, v, 1) for v in good)) == [cbor2.dumps(v) for v in good]
    assert definite(array(256), b"\x82" + array(256) + b"\x9f\xff", b"\x82\x80" + array(256)) == [None] * 3
    # The first one gives a byte to the second one
    assert definite(b"\x82\x9f\xff" + array(256)) == [cbor2.dumps([[], [1] * 256])]


def test_wrong(definite):
    bad = "ff 9f 9f01 bf bf01ff bf0102 bf01ff02 5f 5f41 5f4101 5f6161ff 7f4101ff 5f5f4101ffff 5f01ff 8201ff 9f8201ffff 81ff c1ff 9fc1ff a101ff 1f 3f df fc 9ffcff 01ff 9fffff"
    for x, out in zip(bad.split(), definite(*map(bytes.fromhex, bad.split()))):
        assert out is None, x
    nested = lambda n: b"\x9f" * n + b"\xff" * n        # noqa: E731
    assert definite(nested(17), nested(18), b"\x81" * 17 + b"\0") == [b"\x81" * 16 + b"\x80", None, None]
    assert definite(b"\x81" * 16 + b"\0") == [b"\x81" * 16 + b"\0"]


def test_senml(definite, tmp_path):
    """RFC 8428: the array should have an indefinite length in a stream."""
    run = program(tmp_path, (HERE / "senml.cddl").read_text(), SENML_OPTIONS, ["SenML_Pack"])
    stream = b"\x9f" + SENML[1:] + b"\xff"
    assert run("SenML_Pack", stream) is None
    assert run("SenML_Pack", stream, True) == run("SenML_Pack", SENML)
    out, = definite(stream)
    assert out == SENML and run("SenML_Pack", out) is not None


def test_decoder(tmp_path):
    cddl = "m = [a: bstr .cbor [* 0..9], b: [* 0..9]]\nn = [? a: 0..9, b: 0..9]\no = (a: 0..9, b: [* bool], ? c: 0..9)\np = [a: any, b: [a: any]]\nq = { 0 => bool }"
    run = program(tmp_path, cddl, "m root\nm.a max=3\nm.b max=3\nn root\no root\no.b max=2\np root\np-b.a raw\np.a raw\nq root", list("mnopq"))
    x = bytes.fromhex
    for root, data, want in (
            ("m", "9f 43 9f01ff 9f02ff ff", "82 42 8101 8102"), ("m", "82 41 80 9fff", "82 41 80 80"), ("m", "9f 4481020304 80 ff", None), ("m", "9f 41 9f 80 ff", None), ("m", "9f 42 80ff 80 ff", None),
            ("n", "9f 05 ff", "81 05"), ("n", "9f 05 06 ff", "82 05 06"), ("n", "9f ff", None), ("n", "9f 05 06 07 ff", None),
            ("o", "01 9fff 02", "01 80 02"), ("o", "01 9f f5 ff", "01 81 f5"), ("o", "01 81 f5 ff", None), ("o", "01 80 ff", None),
            ("p", "9f 9f01ff 9f 5f4101ffff ff", "82 9f01ff 81 5f4101ff"), ("p", "9f 01 81 9fff ff", "82 01 81 9fff"), ("p", "9f 01 81 02 ff ff", None),        # any: as it was
            ("q", "bf 00f5 01" + "9f" + "01" * 300 + "ff ff", "a1 00f5"), ("q", "bf" + "".join(f"19{i:04x}01" for i in range(300, 700)) + "00f4 ff", "a1 00f4"),
            ("q", "bf 00f5 01 5f 4101 4102 ff ff", "a1 00f5"), ("q", "bf 00 ff", None), ("q", "bf 00f5 01 bf01ff ff", None), ("q", "bf 00f5 01 5f 6161 ff ff", None), ("q", "bf 00f5 01 5f 5f4101ff ff ff", None),
            ("q", "bf 00f5", None), ("q", "bf 00f5 01 ff", None), ("q", "bf 00f5 01" + "9f" * 15 + "ff" * 15 + "ff", "a1 00f5"), ("q", "bf 00f5 01" + "9f" * 17 + "ff" * 17 + "ff", None)):
        assert run(root, x(data), True) == (want and x(want)), (root, data)
        assert run(root, x(data)) is None, (root, data)


def test_raw_before_others(tmp_path):
    """The encoder counts the items: one with an indefinite length is refused, not written with a wrong count."""
    run = program(tmp_path, "m = [? a: tstr, b: any, c: 0..9]", "m root\nm.b raw", ["m"])
    x = bytes.fromhex
    assert run("m", x("83 6161 8101 05"), True) == x("83 6161 8101 05")
    with pytest.raises(ValueError):         # "not encoded"
        run("m", x("83 6161 9f01ff 05"), True)
