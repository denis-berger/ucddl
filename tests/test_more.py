# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Controls of RFC 9165, and what is rarely in a CDDL. Same needs as test_ucddl.py."""
import cbor2
import pytest

from test_public import program, ucddl
from test_random import encoded

T = cbor2.CBORTag
I = 2**31
# CDDL, options, good, bad. A pair: what the encoder writes instead.
CASES = {
    "ne": ("[a: uint .ne 5, b: int .ne -1, c: tstr .ne \"ab\", d: bstr .ne h'01', e: (1 / 5 / 9) .ne 5, f: (uint .ne 7) .le 9, g: (0..9) .ne 0, h: (-5..-1) .ne -1]", "\nX.a type=u8",
           [[4, 0, "a", b"", 1, 9, 1, -2], [255, I - 1, "abc", b"\x01\x02", 9, 8, 9, -5]],
           [[5, 0, "a", b"", 1, 9, 1, -2], [4, -1, "a", b"", 1, 9, 1, -2], [4, 0, "ab", b"", 1, 9, 1, -2], [4, 0, "a", b"\x01", 1, 9, 1, -2], [4, 0, "a", b"", 5, 9, 1, -2],
            [4, 0, "a", b"", 1, 7, 1, -2], [4, 0, "a", b"", 1, 10, 1, -2], [4, 0, "a", b"", 1, 9, 0, -2], [4, 0, "a", b"", 1, 9, 1, -1], [4, 0, "a", b"", 1, 9, 1, 0]]),
    "ne2": ("{ ? 1 => uint .ne 5, ? (2 => tstr .ne \"a\", 3 => bool), 4 => (int .ne 0) / null, ? 5 => (bstr .size 2) .ne 'ab' }", "\nX.k1 type=u8\nX.k5 inline",
            [{4: None}, {1: 4, 4: 1}, {2: "", 3: True, 4: -1}, {4: 5, 5: b"bb"}], [{4: 0}, {1: 5, 4: 1}, {2: "a", 3: True, 4: 1}, {4: 1, 5: b"ab"}]),
    "ne3": ("[5, a: bool] / [(0..9) .ne 5, b: 0..9]", "", [[5, True], [4, 1]], [[5, 1], [4, True]]),
    "ne4": ("uint .ne 24", "type=u8", [23, 25], [24]),
    "ne5": ("[a: (uint .size 8) .ne 18446744073709551615, b: (uint .size 8) .ne 0, c: (1 / 5 / 9) .ne 1, d: (1 / 5 / 9) .ne 9]", "",
            [[2**64 - 2, 2**64 - 1, 5, 1], [0, 1, 9, 5]], [[2**64 - 1, 1, 5, 1], [0, 0, 5, 1], [0, 1, 1, 1], [0, 1, 5, 9]]),
    "empty": ("[a: {}, b: [], c: { ? (1 => bool // 2 => tstr) }, d: { ? (0 => 0, 1 => bool // 0 => 1, 2 => tstr) }]", "",
              [[{}, [], {}, {}], [{}, [], {1: True}, {0: 1, 2: "a"}], [{}, [], {2: "a"}, {0: 0, 1: False}], ([{5: 1}, [1, 2], {3: 4}, {0: 2}], [{}, [], {}, {}])],
              [[[], [], {}, {}], [{}, {}, {}, {}], [{}, [], [], {}]]),
    "list": ("[x: X-l]\nX-l = [* X-l]", "\nX-l max=2", [[[]], [[[], [[[]]]]]], [[[[], [], []]], [[1]], [[None]], [{}]]),
    "list2": ("[x: X-l / null]\nX-l = #6.5({ * X-k => bstr .cbor X-l })\nX-k = 0..9", "\nX-l max=2",
              [[None], [T(5, {})], [T(5, {1: cbor2.dumps(T(5, {2: cbor2.dumps(T(5, {}))})), 3: cbor2.dumps(T(5, {}))})]], [[{}], [T(5, {1: b""})], [T(5, {1: cbor2.dumps({})})], [T(5, [])]]),
    "list3": ("[* X / null]", "max=2", [[], [None], [[None, []], [[]]]], [[1], [[], [], []]]),
    "cat": ("[a: \"ab\" .cat \"c\\\"d\", b: h'01' .cat 'ab', c: X-n .plus 3, d: X-n .plus -10, e: b64'AQL_', f: 1.5 .plus 1, g: 'it' .cat X-t]\nX-n = 5\nX-t = \"em\"", "",
            [["abc\"d", b"\x01ab", 8, -5, b"\x01\x02\xff", 2.5, b"item"]], [["abc", b"\x01ab", 8, -5, b"\x01\x02\xff", 2.5, b"item"], ["abc\"d", b"\x01ab", 8, -5, b"\x01\x02\xff", 2.5, "item"]]),
    "det": ("[a: \"  x\n    y\n\" .det \"   z\n\"]", "", [["x\n  y\nz\n"]], [["  x\n    y\n   z\n"]]),
    "cborseq": ("[a: bstr .cborseq [* 0..9], b: bstr .cborseq X-s, ? c: bstr .cborseq [? bool, tstr]]\nX-s = [n: 0..9, ? t: tstr]", "\nX-a.v0 max=3",
                [[b"", b"\x01"], [b"\x01\x02\x03", b"\x01\x61a", b"\xf4\x61b"], [b"", b"\x01", b"\x60"]],
                [[b"\x01" * 4, b"\x01"], [b"\x0a", b"\x01"], [b"\x81\x01", b"\x01"], [b"", b""], [b"", b"\x81\x01"], [b"", b"\x01\x60\x01"], [b"", b"\x01\x62a"], [b"", b"\x01", b"\xf4"], ["", b"\x01"]]),
    "cborseq2": ("bstr .size 0 / bstr .cborseq [1*3 0..9]", "\nX-v1-value.v0 max=3", [b"", b"\x01", b"\x01\x02\x03"], [b"\x0a", b"\x01" * 4]),
    "major": ("[#0, #1, #2, #3, #7.20, #7.21, #7.25, #6.9(#3), #7.22]", "\nX.v0 type=u8", [[255, -I, b"a", "a", False, True, 1.5, T(9, "x"), None]],
              [[-1, -1, b"a", "a", False, True, 1.5, T(9, "x"), None], [1, 0, b"a", "a", False, True, 1.5, T(9, "x"), None], [1, -1, "a", "a", False, True, 1.5, T(9, "x"), None],
               [1, -1, b"a", "a", False, True, 1, T(9, "x"), None]]),
    "size": ("[a: uint .size (1..3)]", "", [[0], [2**24 - 1]], [[2**24], [-1]]),
    "once": ("{ * 1 => bool, + 2 => 0..9, 0*1 \"a\" => tstr }", "", [{2: 1}, {1: True, 2: 1, "a": "b"}], [{}, {1: True}, {2: 10}]),
    "null": ("{ ? 1 => 0..9 / null, ? 2 => tstr / null, ? 3 => X-n, ? (4 => bool, ? 5 => int / null) }\nX-n = [x: bool] / null", "",
             [{}, {1: None}, {1: 5, 2: None}, {2: "", 3: None}, {3: [True]}, {4: True}, {4: True, 5: None}, {4: True, 5: 7}], [{1: 10}, {2: 1}, {3: []}, {5: None}, {5: 1}, {4: None}]),
    "null2": ("[a: bool, ? b: 0..9 / null, ? c: tstr / null]", "", [[True], [True, None], [True, 5, None], [True, None, "a"]], [[True, 10], [True, "a"], [True, 5, 5], []]),
    "others": ("{ a: 0..9, ? b: bool, * tstr => 0..99, * (1..5 / bstr) => [x: bool], * int => any }", "\nX.tstr max=2\nX.v3 max=2",
               [{"a": 1}, {"a": 1, "b": True, "c": 5, "": 6, 5: [True], b"x": [False]}, ({7: [1], "c": 1, -1: 2, "a": 5}, {"a": 5, "c": 1}),
                ({"a": 1, 1: [True], 2: [True], -3: 5}, {"a": 1, 1: [True], 2: [True]}), ({"a": 1, 1.5: 2}, {"a": 1})],
               [{"c": 1}, {"a": 1, "c": 100}, {"a": 1, "c": 1, "d": 2, "e": 3}, {"a": 1, 1: 2}, {"a": 1, 1: [True], 2: [True], 3: [True]}, {"a": 10, "c": 1}, {"a": 1, b"x": None}]),
    "others2": ("{ + tstr => uint .size 1, * -5..-1 => any, 0*1 (6..9) => bool }", "\nX.tstr max=3\nX.v1 max=1 name=raws\nX.v1.value raw\nX.v2 max=1 name=one",
                [{"a": 1}, {"a": 1, "b": 2, "c": 3, -1: [1, {}], 7: True}], [{}, {-1: 1}, {"a": 256}, {"a": 1, 7: True, 8: True}, {"a": 1, -1: 1, -2: 1}, {"a": 1, 7: 5}]),
    "others4": ("{ 1 => bool, * 2..5 => 0..9, * 6..9 => bool, * int => any }", "\nX.v1 max=1\nX.v2 max=2",
                [{1: True, 2: 5, 6: True}, {1: True, 2: 5, 6: True, 7: False}, ({1: True, 6: True, 20: 5}, {1: True, 6: True})],
                [{1: True, 2: 5, 3: 5}, {1: True, 6: True, 7: True, 8: True}, {1: True, 2: True}, {1: True, 6: 5}]),
    "others3": ("{ t: 0, * 10..99 => X } / { t: 1, + 10..99 => bool }", "\nX-v0.v1 max=3\nX-v1.v1 max=40",
                [{"t": 0}, {"t": 0, 10: {"t": 1, 11: True}, 12: {"t": 0, 99: {"t": 0}}},
                 {"t": 0, 10: {"t": 0, 11: {"t": 0, 20: {"t": 0}}}, 12: {"t": 0, 13: {"t": 1, 14: True}}}, {"t": 1, **dict.fromkeys(range(10, 33), True)}, {"t": 1, **dict.fromkeys(range(10, 50), False)}],
                [{"t": 1}, {"t": 0, 10: True}, {"t": 1, **dict.fromkeys(range(10, 51), False)}, {"t": 1, 10: {"t": 0}}]),
}


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    cddl, options = [], []
    for name, (text, opts, _, _) in CASES.items():
        cddl.append(f"{name} = {text}".replace("X", name))
        first, *lines = opts.replace("X", name).split("\n")
        options += [f"{name} root {first}", *lines]
    return program(tmp_path_factory.mktemp("more"), "\n".join(cddl), "\n".join(options), list(CASES))


@pytest.mark.parametrize("name", CASES)
def test_case(run, name):
    short = lambda v: cbor2.dumps(v, canonical=True) if name in ("cat", "major") else encoded(v)        # noqa: E731. Floats
    for indef in False, True:
        for v in CASES[name][2]:
            v, want = v if isinstance(v, tuple) else (v, v)
            assert run(name, short(v), indef) == short(want), v
        for v in CASES[name][3]:
            assert run(name, short(v), indef) is None, v


def test_handlers():
    """The limits are enough if the value is the first or the last one, and the others of a map only cost if they are kept."""
    generate = lambda cddl, options="m root": ucddl.Compiler(cddl, options, "t").generate("x")          # noqa: E731
    assert "_ne" not in generate("m = [a: (0..9) .ne 0, b: (0..9) .ne 9, c: (0..9) .ne 10, d: (0..9) .ne \"a\"]")[1]
    assert "uint8_t a;" in generate("m = [a: (-1..200) .ne -1]")[0]
    assert "_open" not in generate("m = { 1 => bool, * tstr => int, * int => any }", "m root\nm.tstr skip")[1]
    h, c = generate("m = { 1 => bool, * tstr => int, * int => any }", "m root\nm.tstr max=4")
    assert "struct t_m_others others[4];" in h and "_dec_open" in c and "_enc_open" in c


def test_lists_in_both_directions():
    """l = [* m], m = [* l]: the first one has the structure and the pointer."""
    h, _ = ucddl.Compiler("r = [l: l, m: m]\nl = [* m]\nm = [* l]", "r root\nl max=2\nl.value max=3\nr.m max=2", "t").generate("x")
    assert "struct t_l_value value[2];" in h and "const struct t_l *value[3];" in h and "struct t_l m[2];" in h


def test_named_keys(tmp_path):
    """&(name: 1) => x: the key is 1, the field is name, also if another rule has this name, and its line can have options."""
    cddl = ("m = {\n  &(id: 1) => uint,  ;@ type=u8\n  ? &(label: 4) => tstr,\n  ? &(neg: -2) => bool,\n  ? &(big: 500) => bool,\n"
            "  ? &(serial: \"serial number\") => bool,\n}\nlabel = 9\n"
            "n = { &(id: 1) => bool }\n"
            "o = { 300 => bool, 4: bool, a-label => bool, b-label => bool }\na-label = 0\nb-label = 1")
    h, c = ucddl.Compiler(cddl, "m root\nn root\no root", "t").generate("x")
    assert "uint8_t id;" in h and "struct ucddl_view label;" in h and "bool neg;" in h and "bool big;" in h and "bool serial;" in h and "bool id;" in h
    assert "bool k300;" in h and "bool k4;" in h and "bool a_label;" in h and "bool b_label;" in h
    assert "// keys: 01 04 21 1901f4 6d73657269616c206e756d626572" in c
    run = program(tmp_path, cddl, "m root\nn root\no root", list("mno"))
    for root, data, want in (("m", "a1 0105", "a1 0105"), ("m", "a2 0105 046161", "a2 0105 046161"), ("m", "a1 01190100", None),
                             ("m", "a2 0105 096161", "a1 0105"), ("n", "a1 01f5", "a1 01f5"),
                             ("m", "a4 0105 21f5 1901f4f4 6d73657269616c206e756d626572f5", "a4 0105 21f5 1901f4f4 6d73657269616c206e756d626572f5"),
                             ("o", "a4 00f5 01f4 04f4 19012cf5", "a4 19012cf5 04f4 00f5 01f4")):
        assert run(root, bytes.fromhex(data)) == (want and bytes.fromhex(want)), (root, data)


def test_same_key_twice(tmp_path):
    """Refused for a field. Unknown keys are ignored, and a list has all its entries."""
    run = program(tmp_path, "m = { 1 => 0..9, ? 2 => [* (0..9 / null)] }\nn = { a: 0..9 }\no = { 1 => 0..9, * tstr => 0..9 }",
                  "m root\nm.k2 max=3\nn root\no root\no.tstr max=3", list("mno"))
    for root, data, want in (("m", "a2 0105 0281f6", "a2 0105 0281f6"), ("m", "a2 0105 0106", None), ("m", "a2 0105 0105", None), ("m", "a3 0105 028107 0281f6", None),
                             ("m", "a3 0105 0901 0902", "a1 0105"), ("n", "a1 616105", "a1 616105"), ("n", "a2 616105 616106", None),
                             ("o", "a2 0105 0106", None), ("o", "a3 0105 616101 616102", "a3 0105 616101 616102")):
        assert run(root, bytes.fromhex(data)) == (want and bytes.fromhex(want)), (root, data)
