# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Options append (a list of a map encoded item by item) and limits (#define of the limits of the CDDL).

    pip install cbor2 pytest
"""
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
  ? 1 => tstr .size (1..8),
  ? 2 => [* item],
  ? 3 => -5..5,
}

item = [s: uint .size 4, ? t: bool]

many = {
    0 => 0..9, 1 => 0..9, 2 => 0..9, 3 => 0..9, 4 => 0..9, 5 => 0..9, 6 => 0..9, 7 => 0..9, 8 => 0..9, 9 => 0..9, 10 => 0..9, 11 => 0..9,
    12 => 0..9, 13 => 0..9, 14 => 0..9, 15 => 0..9, 16 => 0..9, 17 => 0..9, 18 => 0..9, 19 => 0..9, 20 => 0..9, 21 => 0..9, 22 => 0..9,
  ? 23 => [+ item],
}

two = {
    0 => uint .size 2,
  ? 1 => [* item],
  ? 2 => [* item],
}
"""

OPTIONS = """
req      root=enc limits
req.k1   cstr name=name
req.k2   append name=items
req.k3   name=level
item     root=enc
many     root=enc
many.k23 append name=items
two      root=enc
two.k1   append name=a
two.k2   append name=b
"""

MAIN = r"""
#include <stdio.h>
#include <string.h>

#include "t.h"

static void hex(size_t len, const uint8_t *buf)
{
	for (size_t i = 0; i < len; i++)
		printf("%02x", buf[i]);
	printf("\n");
}

// Items 0..n-1 while they fit, then the length or 0
static void req(size_t size, int n, const char *name)
{
	static uint8_t     buf[4096];
	struct ucbor_enc   e;
	struct ucddl_list  l;
	struct t_req       r = { .k0 = 7, .name = name, .has_level = true, .level = -5 };
	int                added = 0;

	ucbor_enc_init(&e, buf, size);
	t_req_enc_begin(&e, &r, &l);
	for (int i = 0; i < n; i++) {
		struct t_item it = { .s = 1000 * i, .has_t = i % 2, .t = true };

		if (!t_req_items_add(&e, &l, &it))
			break;
		added++;
	}

	size_t len = t_req_enc_end(&e, &l) ? e.len : 0;

	printf("%d ", added);
	hex(len, buf);
}

static void many(int n)
{
	uint8_t           buf[256];
	struct ucbor_enc  e;
	struct ucddl_list l;
	struct t_many     m = { 0 };

	ucbor_enc_init(&e, buf, sizeof(buf));
	t_many_enc_begin(&e, &m, &l);
	for (int i = 0; i < n; i++)
		t_many_items_add(&e, &l, &(struct t_item) { .s = i });
	hex(t_many_enc_end(&e, &l) ? e.len : 0, buf);
}

// na items in a, nb in b, then one more in a, refused: as many as fit, then the counts and the length or 0
static void two(size_t size, int na, int nb)
{
	static uint8_t    buf[256];
	struct ucbor_enc  e;
	struct ucddl_list l;
	int               a = 0, b = 0;

	ucbor_enc_init(&e, buf, size);
	t_two_enc_begin(&e, &(struct t_two) { .k0 = 9 }, &l);
	while (a < na && t_two_a_add(&e, &l, &(struct t_item) { .s = a }))
		a++;
	while (b < nb && t_two_b_add(&e, &l, &(struct t_item) { .s = 100 + b }))
		b++;

	bool back = t_two_a_add(&e, &l, &(struct t_item) { .s = 99 });

	printf("%d %d %d ", a, b, back);
	hex(t_two_enc_end(&e, &l) ? e.len : 0, buf);
}

int main(void)
{
	req(sizeof(buf_size), 3, "ab");
	req(sizeof(buf_size), 0, NULL);
	req(sizeof(buf_size), 300, NULL);
	for (size_t size = 0; size <= 40; size++)
		req(size, 5, "ab");
	many(0);
	many(2);

	// Limits of the CDDL
	printf("%d %d %d %d\n", T_REQ_NAME_SIZE_MIN, T_REQ_NAME_SIZE_MAX, T_REQ_LEVEL_MIN, T_REQ_LEVEL_MAX);

	for (size_t size = 0; size <= 30; size++)
		two(size, 3, 3);
	two(256, 0, 2);

	return 0;
}
"""


@pytest.fixture(scope="module", params=[False, True], ids=["tables", "direct"])
def out(request, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("append")
    h, c = ucddl.Compiler(CDDL, OPTIONS, "t").generate("t", direct=request.param)
    (tmp / "t.h").write_text(h)
    (tmp / "t.c").write_text(c)
    # sizeof(buf_size): the size of the static buffer of req()
    (tmp / "main.c").write_text(MAIN.replace("sizeof(buf_size)", "4096"))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", f"-I{CORE}", "-o", tmp / "x", tmp / "main.c", tmp / "t.c", *CORE.glob("*.c")], check=True)
    return h, subprocess.run([tmp / "x"], capture_output=True, text=True, check=True).stdout.splitlines()


def item(i):
    return [1000 * i, True] if i % 2 else [1000 * i]


def test_items(out):
    lines = out[1]
    assert lines[0] == "3 " + cbor2.dumps({0: 7, 1: "ab", 3: -5, 2: [item(i) for i in range(3)]}).hex()
    # Without any: no entry
    assert lines[1] == "0 " + cbor2.dumps({0: 7, 3: -5}).hex()
    # 255 at most
    n, data = lines[2].split()
    assert n == "255" and cbor2.loads(bytes.fromhex(data))[2] == [item(i) for i in range(255)]


def test_every_size(out):
    """As many items as fit, never a message cut, never a write after the end (ASan)."""
    full = {0: 7, 1: "ab", 3: -5}
    for size, line in enumerate(out[1][3:44]):
        n, _, data = line.partition(" ")
        want = {**full, 2: [item(i) for i in range(int(n))]} if int(n) else full
        if data:
            assert cbor2.loads(bytes.fromhex(data)) == want and len(data) // 2 <= size, size
            # + 1: the head of the list has 2 bytes until the end
            assert int(n) == 5 or len(cbor2.dumps({**full, 2: [item(i) for i in range(int(n) + 1)]})) + 1 > size
        else:
            assert int(n) == 0 and len(cbor2.dumps(full)) > size


def test_map_count(out):
    """23 entries: the count of the map takes one more byte with the list."""
    lines = out[1][44:46]
    entries = dict.fromkeys(range(23), 0)
    assert lines[0] == cbor2.dumps(entries).hex()
    assert lines[1] == cbor2.dumps({**entries, 23: [[0], [1]]}).hex() and lines[1].startswith("b818")


def test_limits(out):
    h, lines = out
    assert lines[46] == "1 8 -5 5"
    # uint .size 2 is the C type: no limit
    assert "#define T_REQ_LEVEL_MIN\t(-5)" in h and "T_REQ_K0_" not in h and "T_ITEM_" not in h


def test_two_lists(out):
    """One list after the other: as many as fit, no going back to a closed list."""
    lines = out[1][47:]
    for size, line in enumerate(lines[:31]):
        na, nb, back, *data = line.split()
        na, nb = int(na), int(nb)
        want = {0: 9, **({1: [[i] for i in range(na)]} if na else {}), **({2: [[100 + i] for i in range(nb)]} if nb else {})}
        # Back to a: refused once b was tried, unless a had no item then
        assert back == "0" or na == 0, line
        if back == "1":
            want[1] = [[99]]
        if data:
            assert cbor2.loads(bytes.fromhex(data[0])) == want and len(data[0]) // 2 <= size, size
        else:
            assert len(cbor2.dumps({0: 9})) > size, size
    assert lines[30].startswith("3 3 0 ")
    # a without items is not closed: it can come after b
    assert lines[31] == "0 2 1 " + cbor2.dumps({0: 9, 2: [[100], [101]], 1: [[99]]}).hex()
    assert "_a_add()" in out[0] and "one list after the other" in out[0]


@pytest.mark.parametrize("options, error", [
    ("req root=enc\nreq.k0 append\nitem root=enc", "only for an optional entry of a map"),
    ("req root=enc\nreq.k1 append\nitem root=enc", r"only for a list of a rule, \[\* rule\]"),
    ("req root=enc\nreq.k2 append\nitem root", "item must be a root=enc"),
    ("req root\nreq.k2 append\nitem root=enc", "req must be a root=enc"),
    ("req root=enc\nreq.k0 limits\nreq.k2 skip", "limits: for a rule"),
    ("req root=enc\nreq.k2 skip\nitem root=enc limits", "limits: no field with limits"),
])
def test_errors(options, error):
    with pytest.raises(SystemExit, match=error):
        ucddl.Compiler(CDDL.split("many")[0], options, "t").generate("t")
