# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Option stream: a list decoded item by item, against the same CDDL with max= (a C array).

    pip install cbor2 pytest
"""
import struct
import subprocess
import sys
from pathlib import Path

import cbor2
import pytest

HERE = Path(__file__).parent
CORE = HERE.parent / "src"
sys.path.insert(0, str(HERE.parent / "tools"))

import ucddl  # noqa: E402

CDDL = """
req = {
    0 => uint .size 2,
  ? "rows" => [* item],
  ? 2 => [+ item],
  ? 3 => -5..5,
}

item = [s: uint .size 4, ? t: bool]

arr = [a: uint .size 2, ? b: [* item]]

two = { 0 => uint, ? 1 => [* item], ? 2 => [+ item] }
"""

OPTIONS = """
req      root
req.rows stream name=rows
req.k2   stream name=log
item     root
arr      root
arr.b    stream
two      root
two.k1   stream
two.k2   stream name=needed
"""

MAIN = r"""
#include <stdio.h>
#include <string.h>

#include "t.h"
#include "u.h"

// stream, then max= with another prefix: the same items and the same answer, or the line says so
static void both(const void *buf, size_t len, int indef)
{
	struct ucbor_dec  d, e;
	struct t_req      r;
	struct u_req      a;
	struct ucddl_iter it[2];
	struct t_item     item;
	unsigned long     v[8], w[8];
	int               t[8], u[8], n = 0, m = 0, i;

	(indef ? ucbor_dec_init_indef : ucbor_dec_init)(&d, buf, len);
	bool ok = t_req_dec_begin(&d, &r, it);

	// The two lists: all their items, or the answer is false
	while (ok && n < 8 && t_req_rows_next(&d, it, &item)) {
		v[n] = item.s;
		t[n] = item.has_t ? item.t : -1;
		n++;
	}
	while (ok && m < 8 && t_req_log_next(&d, it + 1, &item)) {
		w[m] = item.s;
		u[m] = item.has_t ? item.t : -1;
		m++;
	}
	ok = ok && t_req_dec_end(&d, it) && ucbor_dec_done(&d);
	printf("S %d", ok);
	if (ok) {
		for (i = 0; i < n; i++)
			printf(" %lu/%d", v[i], t[i]);
		printf(" +");
		for (i = 0; i < m; i++)
			printf(" %lu/%d", w[i], u[i]);
	}

	(indef ? ucbor_dec_init_indef : ucbor_dec_init)(&e, buf, len);
	ok = u_req_dec(&e, &a) && ucbor_dec_done(&e);
	printf(" | A %d", ok);
	if (ok) {
		for (i = 0; i < a.rows_n; i++)
			printf(" %lu/%d", (unsigned long)a.rows[i].s, a.rows[i].has_t ? a.rows[i].t : -1);
		printf(" +");
		for (i = 0; i < a.log_n; i++)
			printf(" %lu/%d", (unsigned long)a.log[i].s, a.log[i].has_t ? a.log[i].t : -1);
	}
	printf("\n");
}

// begin, the list is absent, the items read (at most stop), end, done
static void end(const void *buf, size_t len, int stop)
{
	struct ucbor_dec  d;
	struct t_req      r;
	struct ucddl_iter it[2];
	struct t_item     item;
	int               n = 0;

	ucbor_dec_init(&d, buf, len);

	bool ok = t_req_dec_begin(&d, &r, it);

	while (ok && n < stop && t_req_rows_next(&d, it, &item))
		n++;
	bool end = ok && t_req_dec_end(&d, it);

	printf("%d %d %d %d %d\n", ok, r.rows.p == NULL, n, end, ucbor_dec_done(&d));
}

// {0: 1, 2: [[30, true]], 1: [[1000], [1001, false]]}
static size_t two_lists(uint8_t *out)
{
	struct ucbor_enc e;

	ucbor_enc_init(&e, out, 64);
	ucbor_enc_map(&e, 3);
	ucbor_enc_uint(&e, 0);
	ucbor_enc_uint(&e, 1);
	ucbor_enc_uint(&e, 2);
	ucbor_enc_array(&e, 1);		// the list: one item
	ucbor_enc_array(&e, 2);		// [30, true]
	ucbor_enc_uint(&e, 30);
	ucbor_enc_bool(&e, true);
	ucbor_enc_uint(&e, 1);
	ucbor_enc_array(&e, 2);		// the list: two items
	for (int i = 0; i < 2; i++) {
		ucbor_enc_array(&e, i == 0 ? 1 : 2);
		ucbor_enc_uint(&e, 10 + i);
		if (i)
			ucbor_enc_bool(&e, false);
	}
	return e.len;
}

static void others(void)
{
	static const uint8_t in[] = { 0x82, 0x18, 0x19, 0x81, 0x81, 0x19, 0x03, 0xe8 };	// [25, [[1000]]]
	struct ucbor_dec     d;
	struct t_arr         a;
	struct t_two         two;
	struct ucddl_iter    it[2];
	struct t_item        item;
	uint8_t              out[64];
	int                  n, m;
	size_t               len;

	// A list of an array
	ucbor_dec_init(&d, in, sizeof(in));
	bool ok = t_arr_dec_begin(&d, &a, &it[0]);
	n = 0;
	while (ok && n < 4 && t_arr_b_next(&d, it, &item))
		n++;
	bool end = ok && t_arr_dec_end(&d, it);

	printf("%d %u %d %d %d\n", ok, a.a, n, end, ucbor_dec_done(&d));

	// Two lists: an iterator each, in the order of the CDDL
	len = two_lists(out);
	ucbor_dec_init(&d, out, len);
	ok = t_two_dec_begin(&d, &two, it);
	n = 0;
	while (ok && n < 4 && t_two_k1_next(&d, it, &item))
		n++;
	m = 0;
	while (ok && m < 4 && t_two_needed_next(&d, it + 1, &item))
		m++;
	end = ok && t_two_dec_end(&d, it);

	printf("%d %lu %d %d %d %d\n", ok, (unsigned long)two.k0, n, m, end, ucbor_dec_done(&d));

	// Only the first one read: refused
	ucbor_dec_init(&d, out, len);
	ok = t_two_dec_begin(&d, &two, it);
	while (ok && t_two_k1_next(&d, it, &item))
		;
	end = ok && t_two_dec_end(&d, it);

	printf("%d %d\n", ok, end);

}

int main(int argc, char **argv)
{
	static uint8_t buf[65536];
	FILE          *f = fopen(argv[1], "rb");
	size_t         size = fread(buf, 1, sizeof(buf), f), at = 0;

	fclose(f);
	while (at + 4 <= size) {
		int    indef = buf[at], stop = buf[at + 1];
		size_t len   = buf[at + 2] << 8 | buf[at + 3];

		at += 4;
		both(buf + at, len, indef);
		end(buf + at, len, stop == 255 ? 255 : stop);
		at += len;
	}
	others();
	return 0;
}
"""


def vector(data, indef=False, stop=255):
    return bytes([indef, stop]) + struct.pack(">H", len(data)) + data


def item(s, t=None):
    return [s] if t is None else [s, t]


ROWS = {0: 300, 3: -5, "rows": [item(1000), item(1001, True), item(7)]}
MANY = {0: 300, "rows": [item(1000 + i) for i in range(6)]}
# The list and an item in it, of an indefinite length
INDEF = b"\xa3" + cbor2.dumps(0) + cbor2.dumps(300) + cbor2.dumps("rows") + b"\x9f" + cbor2.dumps([1000]) \
    + b"\x9f" + cbor2.dumps(42) + cbor2.dumps(True) + b"\xff" + cbor2.dumps([7]) + b"\xff" + cbor2.dumps(3) + cbor2.dumps(-5)

REFUSED_ITEM = {0: 300, "rows": [item(1000), item(2**32), item(7)]}

# The key of the list twice
TWICE = b"\xa3" + cbor2.dumps(0) + cbor2.dumps(300) + cbor2.dumps("rows") + cbor2.dumps([item(1000)]) + cbor2.dumps("rows") + cbor2.dumps([item(1001)])

# (bytes, indefinite lengths accepted, items at most in end()): (begin, list absent, items, end, done), then: same answer as max=
MESSAGES = [
    ({0: 300, 3: -5}, 0, 255, "1 1 0 1 1"),
    (ROWS, 0, 255, "1 0 3 1 1"),
    (ROWS, 0, 1, "1 0 1 0 0"),             # stopped before the end: refused
    (ROWS, 0, 2, "1 0 2 0 0"),
    ({0: 300, 2: []}, 0, 255, None),        # at least one item
    ({0: 300, 2: [item(1000), item(1001, False)]}, 0, 255, "1 1 0 0 0"),  # the second list is not read
    ({"rows": [item(1000)], 0: 300}, 0, 255, "1 0 1 1 1"),
    ({"rows": 5}, 0, 255, None),            # not a list
    ({"rows": [1000]}, 0, 255, None),       # an item that is not a list
    (REFUSED_ITEM, 0, 255, "1 0 1 0 0"),   # an item out of its limits: those before are read
    ({0: 300, "rows": [item(1000)]} , 0, 255, "1 0 1 1 1"),
    (cbor2.dumps({0: 300, "rows": [item(1000)]}) + b"\x00", 0, 255, "1 0 1 1 0"),   # bytes after the message
    ({"rows": [item(1000)]}, 0, 255, None),  # a required field is missing
    (MANY, 0, 255, "1 0 6 1 1"),             # more than the array of max=4
    (TWICE, 0, 255, None),                   # the key twice
    (INDEF, 1, 255, None),                   # indefinite lengths
    (INDEF, 0, 255, None),
]


@pytest.fixture(scope="module", params=[False, True], ids=["tables", "direct"])
def out(request, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("stream")
    h, c = ucddl.Compiler(CDDL, OPTIONS, "t").generate("t", direct=request.param)
    (tmp / "t.h").write_text(h)
    (tmp / "t.c").write_text(c)
    h2, c2 = ucddl.Compiler(CDDL, OPTIONS.replace("stream", "max=4"), "u").generate("u")
    (tmp / "u.h").write_text(h2)
    (tmp / "u.c").write_text(c2)
    (tmp / "main.c").write_text(MAIN)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", f"-I{CORE}", "-I{tmp}", "-o", tmp / "x", tmp / "main.c", tmp / "t.c", tmp / "u.c",
                    *CORE.glob("*.c")], check=True)
    (tmp / "vectors").write_bytes(b"".join(vector(cbor2.dumps(m) if isinstance(m, dict) else m, indef, stop) for m, indef, stop, _ in MESSAGES))
    run = subprocess.run([tmp / "x", tmp / "vectors"], capture_output=True, text=True, check=True).stdout.splitlines()
    return h, c, run


def test_against_array(out):
    """Each item is what the C array has, and the message is refused as it is."""
    lines = out[2][:2 * len(MESSAGES)]
    for i, (message, _, _, _) in enumerate(MESSAGES):
        stream, array = lines[2 * i].split(" | ")
        if message is MANY:
            assert stream.startswith("S 1") and array == "A 0", lines[2 * i]     # no max= with stream
        elif message is REFUSED_ITEM:
            assert stream == "S 0" and array == "A 0"       # nothing of it is left once the answer is known
        else:
            # The letter, then what is the same
            assert stream[2:] == array[2:], (message, stream, array)


def test_items(out):
    lines = out[2]
    for i, (message, _, _, wanted) in enumerate(MESSAGES):
        line = lines[2 * i + 1]
        if wanted is None:
            assert line[0] == "0" and line.endswith(" 0 0"), (message, line)
        else:
            assert line == wanted, (message, line)
    assert lines[0] == "S 1 + | A 1 +"
    assert lines[2] == "S 1 1000/-1 1001/1 7/-1 + | A 1 1000/-1 1001/1 7/-1 +"
    # The indefinite list, and an item of an indefinite length in it
    assert lines[30] == "S 1 1000/-1 42/1 7/-1 + | A 1 1000/-1 42/1 7/-1 +"


def test_array_and_two_lists(out):
    lines = out[2][2 * len(MESSAGES):]
    assert lines[0] == "1 25 1 1 1"
    assert lines[1] == "1 1 2 1 1 1"          # two items in the first list, one in the second
    # Only the first one read: refused
    assert lines[2] == "1 0"


def test_header(out):
    h, c, _ = out
    begin = "bool t_req_dec_begin(struct ucbor_dec *d, struct t_req *s, struct ucddl_iter *it);"
    rows = "bool t_req_rows_next(struct ucbor_dec *d, struct ucddl_iter *it, struct t_item *item);"
    end = "bool t_req_dec_end(struct ucbor_dec *d, struct ucddl_iter *it);"
    assert all(x in h for x in (begin, rows, end, "bool t_arr_b_next(struct ucbor_dec *d, struct ucddl_iter *it, struct t_item *item);"))
    # No array: the view of the list
    assert "struct ucddl_view rows;\t\t// the list itself, for t_req_rows_next()" in h and "struct ucddl_view log;" in h
    assert "_dec_begin(), _next() until false, then _dec_end(). One iterator for each list" in h
    assert "ucddl_iter_open(&it[1], d, &s->log, 1, SIZE_MAX)" in c and "ucddl_iter_open(&it[0], d, &s->rows, 0, SIZE_MAX)" in c
    assert c.count("ucddl_iter_end(d, it, 2);") == 2      # req and two



@pytest.mark.parametrize("options, error", [
    ("req root=enc\nreq.rows stream\nreq.k2 max=4\nitem root=enc", "stream: req must be a root, or a root=dec"),
    ("req root\nreq.rows stream\nreq.k2 max=4\nitem root=enc", "stream: item must be a root, or a root=dec"),
    ("req root\nreq.rows max=4\nreq.k2 max=4\nreq.k3 stream\nitem root", r"req.k3: stream: only for a list of a rule, \[\* rule\]"),
    ("req root\nreq.rows stream raw\nreq.k2 max=4\nitem root", "stream: not with raw"),
    ("req root=enc\nreq.rows append stream\nreq.k2 max=4\nitem root=enc", "stream: not with append"),
    ("req root\nreq.rows stream max=4\nreq.k2 max=4\nitem root", "stream: no max="),
    ("req root\nreq.rows stream\nreq.k2 max=4\nitem root\narr root\narr.a stream\narr.b max=4", "arr.a: stream: only for a list of a rule"),
])


def test_errors(options, error):
    with pytest.raises(SystemExit, match=error):
        ucddl.Compiler(CDDL, options, "t").generate("t")
