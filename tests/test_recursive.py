# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Recursive rules and pointers in the decoder. Same needs as test_ucddl.py."""
import json
import re
import subprocess
import sys

import cbor2
import pytest

from test_cose import OPTIONS as COSE, ROOTS
from test_public import CORE, HERE, SUIT, SUIT_OPTIONS, program, ucddl

CDDL = """
node = { id => 0..9, ? kids => [* node], ? next => node, ? pass => tstr }
id   = 0
kids = 1
next = 2
pass = 3                                        ;@ secret
val  = -100..100 / tstr / bool / [* val] / { * tstr => val }
cmd  = [id: 0..9, body]
body = ((0, cmd) // (1, null) // (2, 0..9))
x    = [0, x, 0..5] / [0, x, 6..9] / [1, ? y: #6.5(x)]
a    = [b: b, ? n: 0..9]
b    = { ? 1 => bstr .cbor a, ? 2 => c }
c    = [+ b / null]
seq  = [? s: seq, b: bool, * (n: 0..9, t: seq)]
big  = [one: small, two: small, three: small / null, * four: small]
small = [v: uint .size 8]
odd  = [a: tiny, b: more]
tiny = [v: 0..9]
more = [t: tiny, s: tstr]
"""
OPTIONS = """
node root
node.kids max=3
val root
val.val-v3 max=3
val.val-v4 max=3
cmd root
x root
a root
b.k2 max=2
seq root
seq.v2 max=2
big root
big.two ptr
big.three ptr
big.four max=3
big.four.value ptr
odd root
odd.a ptr
odd.b ptr
more.t ptr
"""
NAMES = "node val cmd x a seq big odd".split()
GOOD = {
    "node": [{0: 1}, {0: 1, 1: [{0: 2}, {0: 3, 1: [{0: 4, 3: "a"}]}], 2: {0: 5, 2: {0: 6}}, 3: "b"}],
    "val": [5, "a", True, [], {}, [1, ["a", {"b": [False]}], {}], {"a": {"b": {"c": [[[-100]]]}}}],
    "cmd": [[1, 1, None], [1, 0, [2, 0, [3, 2, 9]]]],
    "x": [[1], [0, [1], 0], [0, [0, [1], 7], 3], [1, cbor2.CBORTag(5, [0, [0, [0, [1], 6], 6], 6])]],
    "a": [[{}], [{1: cbor2.dumps([{2: [{}, None]}, 3])}, 4], [{2: [{2: [None, {1: cbor2.dumps([{}])}]}]}]],
    "seq": [[True], [[True], False], [[[True], False], False, 1, [True], 2, [[True], False]]],
    "odd": [[[1], [[2], "a"]]],
    "big": [[[1], [2], None], [[1], [2], [3]], [[1], [2], [3], [4], [5], [6]]],
}
BAD = {
    "node": [{}, {0: 1, 2: None}, {0: 1, 2: {}}, {0: 1, 1: [{0: 1}] * 4}, {0: 1, 1: [{0: 10}]}, {0: 1, 1: [None]}, {0: 1, 1: {}}],
    "val": [101, None, [1, 2, 3, 4], [[None]], {1: 1}, {"a": [101]}, b"a"],
    "cmd": [[1], [1, 0], [10, 1, None]],
    "x": [[0, [1], 10], [0, [2], 1], [0, [1]], [1, [1]], [1, cbor2.CBORTag(5, [0])]],
    "a": [[], [{1: b""}], [{1: cbor2.dumps([])}], [{1: cbor2.dumps([{}]) + b"\0"}], [{2: []}], [{2: [{}] * 3}]],
    "seq": [[], [[True]], [True, 1], [True, 1, True], [True, 1, [False], 1, [False], 1, [False]], [[1], True]],
    "odd": [[None, [[2], "a"]], [[1], None], [[1], [None, "a"]]],
    "big": [[[1]], [[1], None, [2]], [[1], [2], [3], None], [[1], [2], [3], [4], [5], [6], [7]]],
}


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    return program(tmp_path_factory.mktemp("recursive"), CDDL, OPTIONS, NAMES)


def test_good(run):
    for name, values in GOOD.items():
        for v in values:
            assert run(name, cbor2.dumps(v)) == cbor2.dumps(v), (name, v)


def test_bad(run):
    for name, values in BAD.items():
        for v in values:
            assert run(name, cbor2.dumps(v)) is None, (name, v)


def chain(n):
    return {0: n % 10} | ({2: chain(n - 1)} if n else {})


@pytest.fixture
def deep():
    """cbor2 in pure Python, as in Debian, needs several calls for each level."""
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(10000)
    yield
    sys.setrecursionlimit(limit)


def test_depth(run, deep):
    for depth in 0, 1, 3, 20, 255:
        data = cbor2.dumps(chain(depth))
        assert run("node", data, DEPTH=depth) == data
        assert run("node", cbor2.dumps(chain(depth + 1)), DEPTH=depth) is None
    # Not the number of pointers
    wide = cbor2.dumps({0: 1, 1: [{0: 2}] * 3, 2: {0: 3, 1: [{0: 2}] * 3}})
    assert run("node", wide, DEPTH=2) == wide and run("node", wide, DEPTH=1) is None
    assert run("node", b"\xa2\x00\x01\x02" * 5000 + b"\xa1\x00\x01") is None


def least(run, name, v):
    """Bytes of memory that it needs."""
    def fits(n):
        try:
            return run(name, data, MEM=n) == data
        except ValueError:          # wrong content of a choice of 2 items: accepted, but not encoded
            return False
    data = cbor2.dumps(v)
    return next(n for n in range(4000) if fits(n))


def test_memory(run):
    """Only for what is in the message, and what a wrong alternative took comes back."""
    assert least(run, "node", {0: 1}) == 0
    one = least(run, "node", chain(1))
    assert one > 0 and least(run, "node", chain(3)) == 3 * one and least(run, "node", {0: 1, 1: [{0: 2}, {0: 3}]}) == 2 * one
    # [0, x, 7]: the first alternative reads x, then refuses 7
    assert least(run, "x", [0, [0, [0, [1], 7], 7], 7]) == least(run, "x", [0, [0, [0, [1], 1], 1], 1])
    # An optional item that does not fit, a byte string, a choice of 2 items
    assert least(run, "seq", [[[True], False], False]) == 2 * least(run, "seq", [[True], False])
    assert least(run, "a", [{1: cbor2.dumps([{1: cbor2.dumps([{}])}])}]) == 2 * least(run, "a", [{1: cbor2.dumps([{}])}])
    assert least(run, "cmd", [1, 0, [2, 0, [3, 2, 9]]]) == 2 * least(run, "cmd", [1, 0, [3, 2, 9]])


def test_alignment(run):
    """Also if that of the memory is wrong, and never after its end."""
    v = cbor2.dumps(GOOD["odd"][0])
    for offset in range(9):
        fits = [run("odd", v, MEM=n, OFFSET=offset) == v for n in range(64)]
        assert fits == sorted(fits) and fits[-1] and not fits[0]


def test_structures():
    h, _ = ucddl.Compiler(CDDL, OPTIONS, "c").generate("msg")
    assert "struct c_node {" in h and "const struct c_node *kids[3];" in h and "const struct c_node *next;" in h
    assert "const struct c_small *four[3];" in h and "struct c_small one;" in h and "const struct c_small *two;" in h
    assert "// node. The decoder needs ucbor_dec_mem()\n" in h and "// small\n" in h


def test_pointer_is_cut_once():
    """The first rule of the loop, whatever the root. ptr puts the pointer somewhere else."""
    cddl = "a = [x: 0..9, ? b: b]\nb = { ? 1 => a, ? 2 => c }\nc = [a: a / null]\nr = [b: b]"
    for root in "a", "b", "r":
        h, _ = ucddl.Compiler(cddl, f"{root} root", "t").generate("x")
        assert len(re.findall(r"const struct t_a \*\w+;", h)) == 2 and "struct t_b b;" in h and "*b;" not in h
    h, _ = ucddl.Compiler(cddl, "r root\na.b ptr", "t").generate("x")
    assert len(re.findall(r"const struct t_\w+ \*\w+;", h)) == 1 and "const struct t_b *b;" in h and "struct t_a k1;" in h
    # Without recursion, or with raw: no pointer
    h, c = ucddl.Compiler(cddl, "r root\na.b raw", "t").generate("x")
    assert not re.search(r"const struct t_\w+ \*\w+;", h) and "PTR" not in re.sub("HAS_PTR", "", c)


def to_json(tmp_path, cddl, options, v):
    h, c = ucddl.Compiler(cddl, options, "t").generate("msg", names=True)
    (tmp_path / "msg.h").write_text(h)
    (tmp_path / "msg.c").write_text(c)
    (tmp_path / "main.c").write_text("""
#include <stdio.h>
#include "msg.h"
#include "ucddl-text.h"
static void out(void *ctx, char c) { (void)ctx; putchar(c); }
int main(void)
{
	static uint8_t b[4096];
	struct ucbor_dec d;
	ucbor_dec_init(&d, b, fread(b, 1, sizeof(b), stdin));
	return !ucddl_print_json(&d, &t_node_names, out, NULL);
}""")
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-fsanitize=address,undefined", f"-I{CORE}", "-o", tmp_path / "x", tmp_path / "main.c",
                    tmp_path / "msg.c", *CORE.glob("*.c")], check=True)
    return json.loads(subprocess.run([tmp_path / "x"], input=cbor2.dumps(v), capture_output=True, check=True).stdout)


def test_json(tmp_path):
    """Names at each level, and nothing secret."""
    cddl = """
node = { id => 0..9, ? kids => [* node], ? next => node, ? pass => tstr, ? hide => hid }
id = 0
kids = 1
next = 2
pass = 3   ;@ secret
hide = 4
hid = [? h: hid, n: 0..9, * (k: tstr, key: h2)]
h2 = [? h: hid, ? p: tstr]
"""
    v = {0: 1, 1: [{0: 2, 3: "S1", 2: {0: 3, 3: "S2", 1: [{0: 4, 3: "S3"}]}}], 4: [[1], 2, "k", [[3, "k", ["S4"]], "S5"]]}
    assert to_json(tmp_path, cddl, "node root\nnode.kids max=3\nhid.v2 max=2\nh2.p secret", v) == {
        "id": 1, "kids": [{"id": 2, "pass": "***", "next": {"id": 3, "pass": "***", "kids": [{"id": 4, "pass": "***"}]}}], "hide": "***"}


def test_json_choice(tmp_path):
    """One row for all the alternatives. It is hidden if they differ and one can have a secret."""
    cddl = "node = { t: 0, n: node } / { t: 1, n: 0..9 } / { t: 2, p: tstr }"
    assert to_json(tmp_path, cddl, "node root\nnode-v2.p secret", {"t": 0, "n": {"t": 2, "p": "S"}}) == {"t": 0, "n": {"t": 2, "p": "***"}}
    cddl = "node = { 0 => 0, 1 => node } / { 0 => 1, 1 => 0..9 } / { 0 => 2, 3 => tstr }"
    assert to_json(tmp_path, cddl, "node root\nnode-v2.k3 secret", {0: 0, 1: {0: 2, 3: "S"}}) == {"k0": 0, "k1": "***"}


def test_cose_recipients(tmp_path):
    """RFC 9052: recipients inside recipients."""
    run = program(tmp_path, (HERE / "cose.cddl").read_text(), COSE, ROOTS)
    inner = [b"", {1: -3}, b"key"]
    for v in [*inner, [inner]], [*inner, [[*inner, [inner, inner]], inner]]:
        data = cbor2.dumps(cbor2.CBORTag(96, [b"", {}, None, [v, inner]]))
        assert run("COSE_Encrypt_Tagged", data) == data
        assert run("COSE_Encrypt_Tagged", data, DEPTH=0) is None and run("COSE_Encrypt_Tagged", data, MEM=8) is None
        wrong = cbor2.dumps(cbor2.CBORTag(96, [b"", {}, None, [[*inner, [[*inner, []]]]]]))
        assert run("COSE_Encrypt_Tagged", wrong) is None


def test_suit_commands(tmp_path):
    """run-sequence and try-each inside themselves."""
    run = program(tmp_path, (HERE / "suit.cddl").read_text() + (HERE / "cose.cddl").read_text(), SUIT_OPTIONS, SUIT)
    d = cbor2.dumps
    one = d([3, 15])
    two = d([32, d([3, 15, 32, one]), 15, [one, d([15, [one, one, None]])], 12, 1])
    for v in [one, two], [two, two, None]:
        assert run(SUIT[1], d(v), MEM=1 << 20) == d(v)
        assert run(SUIT[1], d(v), MEM=1 << 20, DEPTH=1) is None
    assert run(SUIT[1], d([one, d([32, d([3, 16])])]), MEM=1 << 20) is None
