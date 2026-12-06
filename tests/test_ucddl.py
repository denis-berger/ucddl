# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Checks ucddl.py, and its C code against cbor2 and zcbor.

    pip install cbor2 zcbor==0.9.3 pytest
    pytest test_ucddl.py

Needs cmake and a host C compiler.
"""
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from importlib.resources import files
from pathlib import Path

import cbor2
import pytest
from zcbor.zcbor.zcbor import DataTranslator

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "tools"))

import ucddl  # noqa: E402

CDDL, OPTIONS = (HERE / "msg.cddl").read_text(), (HERE / "msg.options").read_text()
U32 = 2**32 - 1


class F:
    """Float with this size in CBOR."""
    def __init__(self, v, size=4):
        self.format = {2: ">e", 4: ">f", 8: ">d"}[size]
        self.size, self.v = size, struct.unpack(self.format, struct.pack(self.format, v))[0]

    def __eq__(self, other):
        return self.v == getattr(other, "v", other)

    def __hash__(self):
        return hash(self.v)

    def __repr__(self):
        return f"F({self.v}, {self.size})"


def dumps(v):
    def write(encoder, f):
        encoder.write({2: b"\xf9", 4: b"\xfa", 8: b"\xfb"}[f.size] + struct.pack(f.format, f.v))
    return cbor2.dumps(v, default=write)


@pytest.fixture(scope="module")
def exe(tmp_path_factory):
    build = tmp_path_factory.mktemp("cbor")
    subprocess.run(["cmake", "-S", HERE, "-B", build], check=True, capture_output=True)
    subprocess.run(["cmake", "--build", build], check=True, capture_output=True)
    return build / "test-msg"


def run(exe, *messages):
    """(value after a round trip or None, JSON or None) of each message."""
    lines = [(m if isinstance(m, bytes) else dumps(m)).hex() + "\n" for m in messages]
    # Each message is also damaged 2000 times: in parallel, one process for each core
    n = -(-len(lines) // (os.cpu_count() or 1))
    with ThreadPoolExecutor() as pool:
        runs = pool.map(lambda i: subprocess.run([exe, "all"], input="".join(lines[i:i + n]), capture_output=True, text=True),
                        range(0, len(lines), n))
    out = ""
    for r in runs:
        assert r.returncode == 0, r.stdout[-2000:] + r.stderr
        out += r.stdout
    result = []
    for line in out.splitlines():
        msg, _, js = line.partition(" ")
        result.append((None if msg == "-" else bytes.fromhex(msg), None if js == "-" else json.loads(js)))
    assert len(result) == len(messages)
    return result


# ---- Random messages ----

def pick(r, low, high):
    return r.choice([low, high, r.randint(low, high), min(max(r.randint(-30, 300), low), high)])


def text(r, low, high):
    return "".join(r.choice('aZ"\\\n ') for _ in range(pick(r, low, high)))


def rec(r):
    v = [pick(r, 0, 255), pick(r, -10, 10)]
    if r.random() < .5:
        v.append(text(r, 0, 5))
        if r.random() < .5:
            v.append(r.random() < .5)
    return v


def null_or(r, v):
    return None if r.random() < .3 else v


def command(r):
    kind = r.choice([0, 1, 3])
    v = [pick(r, 1, U32), kind, {0: rec(r), 1: None, 3: [pick(r, 0, U32), pick(r, 0, U32)]}[kind]]
    return v + [pick(r, 0, U32)] * (r.random() < .5)


def keys(r):
    v = {-1: pick(r, 0, U32), 300: pick(r, 0, 255), -70000: r.random() < .5, "text": text(r, 0, 5), "name": rec(r), 'a "b"': pick(r, 8, 500),
         "code": r.randbytes(pick(r, 1, 8)), "units": {k: pick(r, -9, 9) for k in r.sample(["V", "mA", "%RH", "\""], r.randint(1, 3))},
         5: r.randint(0, 2)}
    return {k: x for k, x in v.items() if k not in (-70000, 'a "b"', "code", "units") or r.random() < .7}


def event(r):
    v = {0: pick(r, 0, U32), 1: r.randint(0, 2)}
    match v[1]:
        case 0:
            v[2] = rec(r)
        case 1:
            v |= {2: text(r, 0, 8)} | ({3: r.random() < .5} if r.random() < .5 else {})
        case 2:
            v[4] = [r.randint(0, 2) for _ in range(r.randint(0, 4))]
    return v


def floats(r):
    real = lambda: r.choice([0.0, 1.0, round(r.uniform(-100, 100), 2), r.uniform(-1e9, 1e9), 1e-7 * r.random()])     # noqa: E731
    v = [F(r.choice([0.0, 0.5, -65504.0, r.uniform(-99, 99)]), 2), F(real()), F(real(), 8), F(real()), F(r.choice([0, 100, r.uniform(0, 100)])),
         F(r.choice([-1.5, -5e-324, r.uniform(-1.5, -1e-9)]), 8), F(1.5, 2), [F(real(), 8) for _ in range(r.randint(0, 3))]]
    return v + ([F(r.uniform(0, 9))] if r.random() < .5 else [])


def same_(r):
    return r.choice([cbor2.CBORTag(1001, pick(r, 0, 65535)), cbor2.CBORTag(1002, pick(r, 0, 65535)), r.randint(0, 9), r.randint(100, 200), -5,
                     [0, pick(r, -9, 9)], [1, text(r, 1, 4)], [1, text(r, 1, 4), r.randint(0, 2)]])


def typed(tag, fmt, values):
    return cbor2.CBORTag(tag, struct.pack(f"<{len(values)}{fmt}", *values))


def waves(r):
    some = lambda low, high, least, most: [pick(r, low, high) for _ in range(pick(r, least, most))]      # noqa: E731
    v = {0: typed(69, "H", some(0, 65535, 0, 300)), 1: typed(85, "f", some(-9, 9, 1, 3)), 2: cbor2.CBORTag(74, r.randbytes(8)),
         3: [typed(72, "b", some(-128, 127, 0, 4)) for _ in range(r.randint(0, 2))],
         4: r.choice([typed(64, "B", some(0, 255, 0, 400)), typed(86, "d", some(-9, 9, 0, 2)), True]),
         5: typed(71, "Q", some(0, 2**64 - 1, 1, 2)), 6: cbor2.CBORTag(1003, typed(77, "h", [pick(r, -32768, 32767) for _ in range(3)]))}
    return {k: x for k, x in v.items() if k not in (1, 2, 5) or r.random() < .7}


def track(r):
    v = [pick(r, 0, 255), pick(r, 0, 255), pick(r, 0, 255), text(r, 0, 5), r.random() < .5]
    return v[:r.choice([1, 3, 5])]


def parts(r):
    v = {0: r.random() < .5}
    if r.random() < .6:
        v |= {1: F(r.uniform(-90, 90)), 2: pick(r, 0, 359)}
    if r.random() < .6:
        v |= {3: text(r, 0, 5), 4: null_or(r, pick(r, -9, 9)), 5: [r.randint(0, 9) for _ in range(r.randint(0, 3))]}
    return v | {6: track(r)}


def controls(r):
    v = [pick(r, 0, 100), pick(r, -4, 2**31 - 1), pick(r, -5 * 10**9, 9), F(r.choice([1.5, 1e-30, r.uniform(1e-9, 1.5)])), 7, r.choice([0, 4, 6, 100])]
    return v if r.random() < .5 else v[:5]


def set_(r):
    v = {0: r.choice([0, 1, 4, 5, 512, 517]), 1: "a" * pick(r, 0, 5), 2: r.random() < .5, 3: pick(r, 0, U32)}
    for keys in r.sample([(0,), (1,), (2, 3)], r.randint(0, 2)):
        for k in keys:
            del v[k]
    return v


def seqs(r):
    b = lambda: r.randbytes(r.randint(0, 4))        # noqa: E731
    step = lambda: r.choice([[0, pick(r, 0, 9)], [1, None], [2, [r.random() < .5] * r.randint(1, 2)]])        # noqa: E731
    v = [["a", b(), b()] if r.random() < .5 else ["bc", b()], *(pick(r, 0, 9) for _ in range(r.randint(1, 4)))]
    v += [pick(r, 10, 99), pick(r, -9, 99)] if r.random() < .5 else []
    for _ in range(r.randint(0, 3)):
        v += [pick(r, -9, -1), "x"][:r.randint(1, 2)]
    return [*v, sum((step() for _ in range(r.randint(2, 4))), [])]


def deep(r):
    v = {0: cbor2.CBORTag(4, [pick(r, -2**31, 2**31 - 1), pick(r, -2**63, 2**63 - 1)])}
    digits = lambda least: [r.randint(0, 9) for _ in range(r.randint(least, 3))]        # noqa: E731
    if r.random() < .7:
        v[1] = r.random() < .5
        v |= {2: text(r, 0, 5)} if r.random() < .5 else {}
        if r.random() < .6:
            v |= {3: r.randint(0, 9), 4: digits(0)} | ({5: r.random() < .5} if r.random() < .5 else {})
        v |= {6: digits(1)} if r.random() < .5 else {}
    return v | {7: {k: r.random() < .5 for k in r.sample([*range(-5, 6), "", "a", "bcd"], r.randint(0, 4))}}


def more(r):
    v = {0: 7, 1: "abc", 2: cbor2.CBORTag(1000, pick(r, 0, U32)), 3: cbor2.CBORTag(24, dumps(rec(r))), 4: r.choice([1, 5, 9]),
         5: pick(r, -5 * 10**9, 5 * 10**9), 6: pick(r, 2, 2**40 - 1), 7: r.choice([-7, 3]), 8: keys(r), 9: event(r), 10: same_(r), 11: floats(r), 12: waves(r), 13: parts(r), 14: controls(r), 15: set_(r), 16: seqs(r), 17: deep(r)}
    return {k: x for k, x in v.items() if k not in (1, 3, 6, 7) or r.random() < .7}


def message(r):
    i32 = lambda: pick(r, -2**31, 2**31 - 1)    # noqa: E731
    v = {
        0: pick(r, 0, 255), 1: pick(r, 0, 65535), 2: pick(r, 1, U32), 3: pick(r, 0, 2**64 - 1),
        4: pick(r, -100, 100), 5: pick(r, -1000, 1000), 6: i32(), 7: r.random() < .5,
        8: pick(r, 5, 500), 9: pick(r, 10, 1000), 10: text(r, 1, 10), 11: r.randbytes(pick(r, 0, 300)),
        12: r.randbytes(16), 13: r.randbytes(4), 14: r.randint(0, 2), 15: null_or(r, pick(r, -5, 5)),
        16: null_or(r, text(r, 0, 20)), 17: r.choice([1, "x", [1, {"a": None}], {1: b"z"}]), 18: True, 19: True,
        20: sorted(r.sample(range(1, 41), pick(r, 1, 40))), 21: [pick(r, 0, U32), *(null_or(r, i32()) for _ in range(r.randint(1, 12)))], 22: more(r), 23: rec(r),
        24: [pick(r, 0, 65535) for _ in range(pick(r, 1, 20))], 25: [rec(r) for _ in range(r.randint(1, 3))],
        26: [null_or(r, i32()) for _ in range(r.randint(1, 4))],
        27: {k: null_or(r, i32()) for k in r.sample(range(1, 9), r.randint(0, 8))},
        28: {k: [r.randint(1, 40) for _ in range(r.randint(0, 5))] for k in r.sample(range(1, 9), r.randint(1, 3))},
        29: r.choice([pick(r, 0, 1000), r.randbytes(pick(r, 2, 8)), rec(r)]),
        30: [command(r) for _ in range(r.randint(1, 3))], 31: pick(r, 0, 255),
    }
    for key in (8, 9, 11, 13, 17, 19, 20, 24, 26, 28, 30):
        if r.random() < .3:
            del v[key]
    if v.get(9) == 100:
        del v[9]
    return v


# ---- JSON expected ----

def j_rec(v):
    return dict(zip(("a", "bb", "c", "d"), [v[0], v[1] / 10, *v[2:]]))


def j_cmd(v):
    return dict(zip(("id", "body", "body-value", "expire"), v))


def j_more(v):
    v = {k: x.value if isinstance(x, cbor2.CBORTag) else x for k, x in v.items()}
    v[4] = {1: "low", 5: "mid", 9: "high"}[v[4]]
    v[11] = dict(zip(("half", "temp", "pos", "any", "hum", "neg", "fixed", "rows", "std"), v[11]))
    names = {0: "k0", 1: "k1", 2: "k2", 3: "k3", 4: "k4"}
    v[9] = {names[k]: "***" if k == 2 else [COLORS[c] for c in x] if k == 4 else x for k, x in v[9].items()}
    v[8] = {J_KEYS.get(k, (k, 0))[0]: J_KEYS.get(k, (k, plain))[1](x) for k, x in v[8].items()}
    v[12] = {f"k{k}": x for k, x in v[12].items()}
    v[13] = {f"k{k}": dict(zip(("id", "start", "end", "via", "by"), x)) if k == 6 else x for k, x in v[13].items()}
    v[14] = dict(zip(("le", "gt", "both", "real", "eq", "std"), v[14]))
    v[17] = {f"k{k}": dict(zip(("e10", "m"), x.value)) if k == 0 else x for k, x in v[17].items()}
    v[15] = {f"k{k}": x for k, x in v[15].items()}
    return {("ver", "name", "time", "wrap", "level", "big", "size", "neg", "keys", "event", "same", "reals", "waves", "parts", "ctl", "set", "seqs", "deep")[k]: plain(x) for k, x in v.items()}


def plain(v):
    match v:
        case cbor2.CBORTag():
            return plain(v.value)
        case bytes():
            return v.hex()
        case list():
            return [plain(x) for x in v]
        case dict():
            return {str(k): plain(x) for k, x in v.items()}
    return v


COLORS = ["red", "GREEN", "blue"]
J_KEYS = {-1: ("k_1", plain), 300: ("num", plain), -70000: ("big", plain), "name": ("name", j_rec), 'a "b"': ('a "b"', lambda v: v / 10),
          "code": ("code", lambda v: "***"), 5: ("five", ["red", "GREEN", "blue"].__getitem__)}
NAMES = {0: "u8", 1: "u16", 2: "u32", 3: "u64", 4: "i8", 5: "i16", 6: "i32", 7: "bool", 8: "optional", 9: "def", 10: "text",
         11: "data", 12: "key", 13: "hash", 14: "color", 15: "null", 16: "tnull", 17: "any", 18: "must", 19: "yes", 20: "bits", 21: "row", 22: "more", 23: "rec", 24: "list",
         25: "list1", 26: "nulls", 27: "pairs", 28: "lists", 29: "id", 30: "cmds", 31: "small", 255: "new"}
JSON = {6: lambda v: v / 100, 9: lambda v: v / 10, 12: lambda v: "***", 14: ["red", "GREEN", "blue"].__getitem__, 22: j_more, 23: j_rec,
        25: lambda v: [j_rec(x) for x in v], 29: lambda v: j_rec(v) if isinstance(v, list) else plain(v),
        30: lambda v: [j_cmd(x) for x in v]}


def to_json(v):
    return {NAMES[k]: JSON.get(k, plain)(x) for k, x in v.items()}


# ---- Tests ----

def test_unit(exe):
    r = subprocess.run([exe], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_generated_files_are_up_to_date():
    h, c = ucddl.Compiler(CDDL, OPTIONS, "t").generate("test-msg-gen", names=True)
    assert (HERE / "test-msg-gen.h").read_text() == h and (HERE / "test-msg-gen.c").read_text() == c, "run ucddl.py"


def test_format():
    """The generated C changes only with FORMAT of ucddl.py. format.txt: FORMAT, and a digest of the C of msg.cddl in each mode."""
    modes = {}, {"direct": True}, {"direct": True, "lean": True}
    out = "".join("".join(ucddl.Compiler(CDDL, OPTIONS, "t").generate("f", names=True, **m)) for m in modes)
    got = f"{ucddl.FORMAT} {hashlib.sha256(out.encode()).hexdigest()}\n"
    want = (HERE / "format.txt").read_text()
    assert got == want or got.split()[0] != want.split()[0], "the generated C changed: increase FORMAT in ucddl.py"
    assert got == want, f"FORMAT changed: write {got.strip()} in tests/format.txt"


def test_round_trip(exe):
    r = random.Random(1)
    messages = [message(r) for _ in range(500)]
    prelude = files("zcbor").joinpath("zcbor/prelude.cddl").read_text()
    # zcbor does not know limits with decimals, name: x in a map, \\" in a text, nor the end of a list of tags
    cddl = CDDL.replace("    name: rec", '    "name" => rec').replace("  ? units: {", '  ? "units" => {').replace('a \\"b\\"', "a-bbb")
    cddl = cddl.replace("0.0..100.0", "float").replace("-1.5...0.0", "float").replace("[* ta-sint8]", "[* any]")
    # ... nor these controls
    cddl = cddl.replace("uint .le 100,", "0..100,").replace("int .gt -5,", "int,").replace("(int .ge -5000000000) .lt 10", "int").replace("-90.0..90.0", "float")
    cddl = cddl.replace("(float .gt 0.0) .le 1.5", "float").replace("uint .eq 7", "7").replace("(uint .le 100) .default 5", "uint")
    cddl = re.sub(r"\nset = .*?\nmodes = [^\n]*", "\nset = { ? 0 => uint, ? 1 => tstr, ? 2 => bool, ? 3 => uint }", cddl, flags=re.S)
    cddl = re.sub(r"\nseqs = .*?\nstep-on", "\nseqs = [* any]\nstep-on", cddl, flags=re.S)
    cddl = re.sub(r"\ndeep = .*?\n}", "\ndeep = any", cddl, flags=re.S)
    cddl += "".join(f"{name} = {t}\n" for name, t in ucddl.PRELUDE.items() if name in CDDL and name.startswith("ta-"))
    all_ = DataTranslator.from_cddl(prelude + "\n" + cddl, 1000).my_types["all"]
    for m, (cbor, js) in zip(messages, run(exe, *messages)):
        assert cbor == dumps(m), m
        # The text is the shortest one that gives the same float
        js_f = js["more"]["reals"]
        for k, x in (want := to_json(m))["more"]["reals"].items():
            assert [F(a, b.size) for a, b in zip(js_f[k], x)] == x if k == "rows" else F(js_f[k], x.size) == x, (js_f[k], x)
            want["more"]["reals"][k] = js_f[k]
        for group, k in (("parts", "k1"), ("ctl", "real")):
            if x := want["more"][group].get(k):
                assert F(js["more"][group][k]) == x
                want["more"][group][k] = js["more"][group][k]
        assert js == want
        all_.validate_str(cbor.replace(b'a "b"', b"a-bbb"))


def valid():
    r = random.Random(2)
    while True:
        m = message(r)
        if len(m) == 32 and len(m[22]) == 18 and len(m[22][8]) == 9:
            return m


def test_defaults_and_unknown(exe):
    m = valid()
    for change, want in (
            ({9: 100}, {k: v for k, v in m.items() if k != 9}),                 # default: not written
            ({20: []}, {k: v for k, v in m.items() if k != 20}),
            ({20: [40, 3, 3, 1]}, m | {20: [1, 3, 40]}),                        # sorted, each one once
            ({24: []}, {k: v for k, v in m.items() if k != 24}),                # empty: absent
            ({255: 3, 200: [1], -1: 2, "x": {}}, m),                            # skipped and unknown keys
            ({23: [1, 2, "c", True, 5, [6]]}, m | {23: [1, 2, "c", True]})):    # more items
        (cbor, _), = run(exe, m | change)
        assert cbor == dumps(want), change


BAD = {
    0: [-1, 256, "1", None, 1.0], 1: [65536], 2: [0, 2**32], 3: [-1], 4: [-101, 101], 5: [-1001, 1001],
    6: [-2**31 - 1, 2**31], 7: [0, None], 8: [4, 501, None], 9: [9, 1001], 10: ["", "x" * 11, b"x"], 11: ["x"],
    12: [bytes(15), bytes(17)], 13: [b""], 14: [3], 15: [-6, 6], 16: [1], 18: [False, None, 1], 19: [False], 20: [[0], [41], [64], [1, "2"], [1, None], {}], 21: [[], [1], [1] * 14, [1, 2**31], [1, "x"], [None, 1]],
    23: [[1], [1, 11], [1, 2, "abcdef"], {}],
    24: [[65536], [1] * 21, {}], 25: [[], [[1, 1]] * 4], 26: [[0] * 5, ["x"]], 27: [{0: 1}, {9: 1}, {"1": 1}, []],
    28: [{1: [0]}, {1: [1] * 6}, {1: None}], 29: [1001, b"x", "x", None, {}], 30: [[[0, 1, None]], [[1, 1]], [[1]]],
    31: [256, 2**32, 2**64 - 1],
}


TAG = cbor2.CBORTag
MORE = {0: [6, 8, "7", None], 1: ["abd", "ab", b"abc"], 2: [5, TAG(1001, 5), TAG(1000, -1), TAG(1000, 2**32), TAG(1000, TAG(1000, 5))],
        3: [TAG(24, b""), TAG(24, b"\x01"), TAG(24, dumps([1, 2]) + b"\0"), TAG(24, dumps([1, 11])), dumps([1, 2])],
        4: [0, 2, 10, "1"], 5: [-5 * 10**9 - 1, 5 * 10**9 + 1, 2**64 - 1, -2**64], 6: [0, 2**40, -1], 7: [-6, 0, 4]}


KEYS = {-1: [-1, 2**32, "1"], 300: [256], -70000: [0], "text": ["abcdef", b""], "name": [[1], {}], 'a "b"': [4, 501], "code": [b"", "x"],
        "units": [{}, {"abcd": 1}, {1: 1}, {"": 1}, {"a": 1, "b": 2, "c": 3, "d": 4}, {"a": "b"}], 5: [3]}


def test_keys(exe):
    """Unknown keys, and keys that are not in their shortest form."""
    m = valid()
    k = m[22][8]
    (cbor, _), = run(exe, m | {22: m[22] | {8: {-2: 1, "texts": 2, "tex": 3, b"text": 4, 299: 5, 69999: [6], 1.5: 7, "": 8, **k}}})
    assert cbor == dumps(m)
    head = dumps(k)
    other = head.replace(b"\x19\x01\x2c", b"\x1a\0\0\x01\x2c", 1).replace(b"\x64code", b"\x78\x04code", 1)
    assert len(other) == len(head) + 3
    (cbor, js), = run(exe, dumps(m).replace(head, other))
    assert cbor == dumps(m) and js["more"]["keys"]["code"] == "***" and js["more"]["keys"]["num"] == k[300]


def test_floats(exe):
    m = valid()
    v = [F(1, 2), F(21.3), F(2, 8), F(21), F(50), F(-1, 8), F(1.5, 2), [F(3, 8)]]
    put = lambda i, x: m | {22: m[22] | {11: v[:i] + [x] + v[i + 1:]}}        # noqa: E731
    inf, nan = float("inf"), float("nan")
    good = [(0, F(0.1, 8), F(0.1, 2)), (1, F(21.3, 8), F(21.3)), (1, F(0.5, 2), F(0.5)), (2, F(0.5, 2), F(0.5, 8)), (1, F(inf, 2), F(inf)), (2, F(nan, 8), F(nan, 8)),
            (3, 21, F(21)), (3, -2**40, F(-2**40)), (3, 0, F(0)), (3, 16777217, F(16777216)), (3, 16777219, F(16777220)),
            (4, F(0.0, 8), F(0)), (4, F(-0.0, 2), F(-0.0)), (4, F(100, 2), F(100)), (5, F(-1.5, 2), F(-1.5, 8)), (7, [2**63 - 1, -2**53 - 1, F(1, 2)], [F(2**63, 8), F(-2**53, 8), F(1, 8)]),
            (7, [2**62 + 513, 2**62 + 512], [F(2**62 + 1024, 8), F(2**62, 8)]), (8, F(21.5, 8), None)]
    for (i, x, want), (cbor, _) in zip(good, run(exe, *(put(i, x) for i, x, _ in good))):
        assert cbor == dumps(put(i, want) if want is not None else put(7, v[7])), (i, x)
    bad = [(0, F(65520)), (0, 1), (1, F(1e39, 8)), (1, 21), (1, "1"), (1, None), (2, 2), (3, "1"), (3, 2**63), (3, F(1e39, 8)), (4, F(100.00001)), (4, F(-1e-9)), (4, 50),
           (4, F(nan)), (4, F(inf)), (5, F(0, 8)), (5, F(-0.0, 8)), (5, F(-1.51)), (6, F(1.25, 2)), (7, [True])]
    for (i, x), (cbor, _) in zip(bad, run(exe, *(put(i, x) for i, x in bad))):
        assert cbor is None, (i, x)
    js = [run(exe, put(i, x))[0][1]["more"]["reals"] for i, x in ((1, F(nan)), (1, F(21.3)), (2, F(1e300, 8)), (2, F(0.00002, 8)), (3, 7))]
    assert (js[0]["temp"], js[1]["temp"], js[2]["pos"], js[3]["pos"], js[4]["any"]) == (None, 21.3, 1e300, 0.00002, 7)


def test_typed_arrays(exe):
    m = valid()
    v = {0: typed(69, "H", [1]), 2: TAG(74, b""), 3: [], 4: True, 6: TAG(1003, typed(77, "h", [1, 2, 3]))}
    u16 = lambda n: typed(69, "H", range(n))         # noqa: E731
    # 256: the low byte of the count is 0
    good = [{0: u16(n)} for n in (0, 1, 255, 256, 257, 300)] + [{4: typed(64, "B", [7] * 256)}, {4: typed(64, "B", [])}, {4: typed(86, "d", [1.5])},
                                                              {3: [typed(72, "b", [-1]), typed(72, "b", [])]}, {1: typed(85, "f", [1, 2, 3])}, {5: typed(71, "Q", [2**64 - 1, 1])}]
    for g, (cbor, _) in zip(good, run(exe, *(m | {22: m[22] | {12: v | g}} for g in good))):
        assert cbor == dumps(m | {22: m[22] | {12: dict(sorted((v | g).items()))}}), g
    (cbor, _), = run(exe, m | {22: m[22] | {12: v | {5: typed(71, "Q", [])}}})
    assert cbor == dumps(m | {22: m[22] | {12: v}})           # empty: absent
    bad = [{0: x} for x in (u16(301), TAG(69, b"\0"), TAG(69, b"abc"), TAG(65, b"ab"), b"ab", [1], TAG(69, "ab"), TAG(69, [1]), None)]
    bad += [{1: typed(85, "f", [])}, {1: typed(85, "f", [1] * 4)}, {1: TAG(85, bytes(6))}, {3: [typed(72, "b", [1] * 5)]}, {3: [typed(72, "b", [1])] * 3},
            {4: typed(64, "B", [1] * 401)}, {4: typed(86, "d", [1] * 3)}, {4: TAG(86, bytes(9))}, {5: typed(71, "Q", [1] * 3)}, {6: typed(77, "h", [1, 2, 3])},
            {6: TAG(1003, typed(77, "h", [1, 2]))}, {6: TAG(1003, typed(77, "h", [1] * 4))}]
    for b, (cbor, _) in zip(bad, run(exe, *(m | {22: m[22] | {12: v | b}} for b in bad))):
        assert cbor is None, b


def test_optional_groups(exe):
    """All the fields or none, in any order."""
    m = valid()
    k5, pos, other = {0: True}, {1: F(1.5), 2: 3}, {3: "", 4: None, 5: []}
    good = [k5 | {6: [1]}, k5 | pos | {6: [1, 2, 3]}, k5 | other | {6: [1, 2, 3, "", False]}, k5 | pos | other | {6: [1]}]
    for g, (cbor, _) in zip(good, run(exe, *(m | {22: m[22] | {13: dict(reversed(g.items()))}} for g in good))):
        assert cbor == dumps(m | {22: m[22] | {13: g}})
    full = k5 | pos | other | {6: [1, 2, 3, "", False]}
    bad = [{k: v for k, v in full.items() if k != key} for key in (1, 2, 3, 4, 5)] + [k5 | {6: [1]} | {k: full[k]} for k in (1, 2, 3, 4, 5)]
    bad += [full | x for x in ({1: None}, {2: None}, {3: None}, {5: None}, {6: [1, 2]}, {6: [1, 2, 3, ""]}, {6: [1, None, None]}, {6: [1, 2, None]}, {6: []}, {6: [1, 2, 3, None, None]})]
    for b, (cbor, _) in zip(bad, run(exe, *(m | {22: m[22] | {13: b}} for b in bad))):
        assert cbor is None, b


def test_controls(exe):
    m = valid()
    v = [1, 1, 1, F(1), 7, 6]
    put = lambda i, x: m | {22: m[22] | {14: v[:i] + [x] + v[i + 1:]}}        # noqa: E731
    good = [(0, 0), (0, 100), (1, -4), (1, 2**31 - 1), (2, -5 * 10**9), (2, 9), (3, F(1.5)), (3, F(1e-45)), (5, 100)]
    for (i, x), (cbor, _) in zip(good, run(exe, *(put(i, x) for i, x in good))):
        assert cbor == dumps(put(i, x)), (i, x)
    bad = [(0, 101), (1, -5), (1, 2**31), (2, -5 * 10**9 - 1), (2, 10), (3, F(0)), (3, F(-0.0)), (3, F(1.5000002)), (3, F(float("nan"))), (4, 8), (5, 101)]
    for (i, x), (cbor, _) in zip(bad, run(exe, *(put(i, x) for i, x in bad))):
        assert cbor is None, (i, x)
    (cbor, _), = run(exe, put(5, 5))
    assert cbor == dumps(m | {22: m[22] | {14: v[:5]}})       # .default


def test_set(exe):
    m = valid()
    put = lambda v: m | {22: m[22] | {15: v}}       # noqa: E731
    for v, (cbor, _) in zip(good := [{0: 0}, {0: 517}, {1: ""}, {2: True, 3: 5}, {0: 1, 1: "a", 2: False, 3: 0}], run(exe, *map(put, good))):
        assert cbor == dumps(put(v)), v
    for v, (cbor, _) in zip(bad := [{}, {0: 2}, {0: 256}, {0: 1024}, {0: 2**16 + 1}, {2: True}, {3: 5}, {0: 1, 3: 5}, []], run(exe, *map(put, bad))):
        assert cbor is None, v


def test_seqs(exe):
    m = valid()
    put = lambda v: m | {22: m[22] | {16: v}}       # noqa: E731
    sig, steps = ["a", b"b"], [0, 5, 1, None]
    good = [[sig, 1, steps], [["a", b"", b"b"], 1, 2, 3, 4, steps], [sig, 1, 10, 11, steps], [sig, 1, -1, steps], [sig, 1, -1, "a", -2, -3, "", steps],
            [sig, 1, 10, 99, -9, steps], [sig, 1, [2, [True], 2, [False, True]]]]
    for v, (cbor, js) in zip(good, run(exe, *map(put, good))):
        assert cbor == dumps(put(v)), v
        assert js["more"]["seqs"] == plain(v)
    bad = [[sig, steps], [sig, 1, 2, 3, 4, 5, steps], [["a"], 1, steps], [["a", b"", b"", b""], 1, steps], [["a", 1, b""], 1, steps], [sig, 1, 10, steps], [sig, 1, 10, 100, steps],
           [sig, 1, "a", steps], [sig, 1, -1, -2, -3, -4, steps], [sig, 1, -1, "a", "b", steps], [sig, 1, -1, 10, 11, steps], [sig, 1], [sig, 1, steps, 1], [sig, 1, steps[:2]],
           [sig, 1, steps[:3]], [sig, 1, [*steps, 0]], [sig, 1, steps * 3], [sig, 1, ["a", 1, 1, None]], [], None]
    for v, (cbor, _) in zip(bad, run(exe, *map(put, bad))):
        assert cbor is None, v


def test_deep(exe):
    m = valid()
    put = lambda v: m | {22: m[22] | {17: v}}       # noqa: E731
    start, end = {0: cbor2.CBORTag(4, [-1, 231])}, {7: {1: True, "a": False}}
    good = [{}, {1: True}, {1: True, 2: ""}, {1: False, 6: [1]}, {1: True, 3: 1, 4: []}, {1: True, 2: "a", 3: 1, 4: [2], 5: False, 6: [3]}]
    for v, (cbor, _) in zip(good, run(exe, *(put(start | v | end) for v in good))):
        assert cbor == dumps(put(start | v | end)), v
    bad = [{2: ""}, {6: [1]}, {6: []}, {3: 1, 4: []}, {5: True}, {1: True, 3: 1}, {1: True, 4: [1]}, {1: True, 5: True}, {1: True, 3: 1, 5: True}, {1: True, 2: None},
           {1: True, 6: [1] * 4}, {7: {6: True}}, {7: {"abcd": True}}, {7: {b"a": True}}, {7: {1: 0}}, {7: dict.fromkeys(range(5), True)},
           {0: cbor2.CBORTag(5, [0, 0])}, {0: [0, 0]}, {0: cbor2.CBORTag(4, [0])}, {0: cbor2.CBORTag(4, [0, 2**63])}, {0: cbor2.CBORTag(4, [0, cbor2.CBORTag(2, b"1")])}]
    for v, (cbor, _) in zip(bad, run(exe, *(put(start | end | v) for v in bad))):
        assert cbor is None, v


def test_first(exe):
    """Each alternative, and what none of them accepts."""
    m = valid()
    good = [{9: {0: 5, 1: 0, 2: [1, 2]}}, {9: {0: 5, 1: 1, 2: "a"}}, {9: {0: 5, 1: 1, 2: "a", 3: True}}, {9: {0: 5, 1: 2, 4: []}}, {9: {1: 2, 4: [0], 0: 5}},
            *({10: v} for v in (TAG(1001, 5), TAG(1002, 5), 9, 100, -5, [0, 5], [1, "a"], [1, "a", 2]))]
    for g, (cbor, _) in zip(good, run(exe, *(m | {22: m[22] | g} for g in good))):
        assert cbor2.loads(cbor)[22] == cbor2.loads(dumps(m[22] | g))
    bad = [{9: v} for v in ({}, {0: 5}, {0: 5, 1: 3, 2: [1, 2]}, {0: 5, 1: 0, 2: "a"}, {0: 5, 1: 1, 2: [1, 2]}, {0: 5, 1: 1}, {1: 2, 4: []},
                            {0: 5, 1: 2, 4: [3]}, {0: 5, 1: 2}, [], None)]
    bad += [{10: v} for v in (TAG(1003, 5), TAG(1001, 65536), 10, 99, 201, -4, [0, "a"], [1, 5], [2, 5], [], [0], {}, "a")]
    for b, (cbor, _) in zip(bad, run(exe, *(m | {22: m[22] | b} for b in bad))):
        assert cbor is None, b


def test_refused(exe):
    m = valid()
    bad = [m | {k: v} for k, values in BAD.items() for v in values]
    bad += [m | {22: m[22] | {k: v}} for k, values in MORE.items() for v in values]
    bad += [m | {22: m[22] | {8: m[22][8] | {k: v}}} for k, values in KEYS.items() for v in values]
    bad += [m | {22: m[22] | {8: {k: v for k, v in m[22][8].items() if k != key}}} for key in (-1, 300, "text", "name", 5)]
    bad += [{k: v for k, v in m.items() if k != key} for key in (*range(8), 10, 12, 14, 15, 16, 18, 21, 22, 23, 25, 27, 29, 31)]
    for b, (cbor, _) in zip(bad, run(exe, *bad)):
        assert cbor is None, b
    good = dumps(m)
    assert run(exe, good + b"\0", good[:-1], b"\xbf\xff", b"")[0][0] is None


# ---- Compiler ----

def compile_(cddl, options="m root", **args):
    return ucddl.Compiler(cddl, options, "t").generate("x", **args)


@pytest.mark.parametrize("cddl, options, error", [
    ("m = { k => float }\nk = 0", "m root\nm.k type=u8", "not for this type"),
    ("m = { k => float32 }\nk = 0", "m root\nm.k type=f64", "only for number"),
    ("m = { k => 0..1.5 }\nk = 0", "m root", "limits not supported"),
    ("m = { k => 2.5..1.5 }\nk = 0", "m root", "no value"),
    ("m = { k => 0.0..1e39 }\nk = 0", "m root\nm.k type=f32", "too large"),
    ("m = { ? k => 0.0..1.5 }\nk = 0", "m root\nm.k type=f32 default=2", "out of the limits"),
    ("m = { ? k => float64 }\nk = 0", "m root\nm.k default=2.1", "only 0"),
    ("m = { k => 0.0..1.5 / 1.5..2.0 }\nk = 0", "m root", "also accepts"),
    ("m = { k => n / 1.5 }\nk = 0\nn = number ;@ type=f32", "m root", "also accepts"),
    ("m = { k => 0..4 / 4..8 }\nk = 0", "m root", "v0 also accepts v1"),
    ("m = { a: uint } / { ? b: uint, a: uint }", "m root\nm-v0.a type=u8\nm-v1.a type=u8\nm-v1.b type=u8", "also accepts"),
    ("m = { ? t: 0 } / { ? t: 1 }", "m root", "also accepts"),
    ("m = [x] / [y]\nx = 1 / 5\ny = 5 / 9", "m root", "also accepts"),
    ("m = [0, ? a: bool] / [0..2, b: bool]", "m root", "also accepts"),
    ("m = [* bool] / [bool, bool, bool]", "m root\nm.m-v0 max=2", "also accepts"),
    ("m = bstr / bstr .cbor uint", "m root", "also accepts"),
    ("m = tstr / tstr .size 4", "m root", "also accepts"),
    ("m = { t: 0, a: bool // t: 0, b: bool, a: bool }", "m root", "also accepts"),
    ("m = { t: 0 } / { t: 1 }\nx = 1", "m root\nm.m-v0 name=type", "type cannot be a C name"),
    ("m = { k => [* uint] }\nk = 0", "m root", "use max=n"),
    ("m = [a: [* bool]]", "m root\nm.a max=256", "from 1 to 255"),
    ("m = [a: ta-uint8]", "m root\nm.a max=65536", "to 65535 for a typed array"),
    ("m = [a: ta-uint16le]", "m root\nm.a max=32768", "more than 65535 bytes"),
    ("m = [a: ta-uint16be]", "m root\nm.a max=2", "little endian"),
    ("m = [a: ta-float16le]", "m root\nm.a max=2", "little endian"),
    ("m = [a: bstr]", "m root\nm.a max=2", "little endian"),
    ("m = [a: bool]", "m root\nm.a max=2", "not a list"),
    ("m = [a: #6.69(bstr .size 8)]", "m root\nm.a max=3", "below the minimum"),
    ("m = [a: #6.69(bstr .size 3)]", "m root\nm.a max=3", "no size that fits"),
    ("m = [a: ta-uint8 / null]", "m root\nm.a max=3", "null is not supported"),
    ("m = [? a: #6.1(ta-uint8)]", "m root\nm.a max=3", "optional typed array inside"),
    ("m = [a: ta-uint8 / ta-uint8]", "m root\nm-a.ta-uint8 max=3", "same C name|also accepts"),
    ("m = { k => [3* uint] }\nk = 0", "m root\nm.k max=2", "below the minimum"),
    ("m = { k => { * bool => uint } }\nk = 0", "m root\nm.k max=2", "only integers and strings"),
    ("m = { k => uint, 5: uint }\nk = 5", "m root", "second entry with this key"),
    ("m = { \"a\": uint, a: uint }", "m root", "second entry with this key"),
    ("m = { \"a b\": uint, \"a-b\": uint }", "m root", "same C name"),
    ("m = { 1.5: uint }", "m root", "entry not supported"),
    ("m = { " + "a" * 300 + ": bool }", "m root", "key too long"),
    ("m = { tstr => uint }", "m root", "list: use max=n"),
    ("m = { 1 => bool, * tstr => bstr }", "m root", "m.tstr: the other entries of a map: use max=n, or skip"),
    ("m = { 1 => bool, * 5..9 => bool }", "m root", "m.v1: the other entries of a map: use max=n"),
    ("m = { 1 => bool, * tstr => bstr }", "m root\nm.tstr max=3 raw", "only max=, name= or skip"),
    ("m = { 1 => bool, * tstr => any }", "m root\nm.tstr max=3", "m.tstr.value: type not supported"),
    ("m = [a: (5..5]", "m root", "CDDL syntax error"),
    ("m = [a: tstr .json [x: bool]]", "m root", "unknown control operator `json`"),
    ("m = { 1 => bool, * (tstr => bstr) }", "m root", "m.tstr: the other entries of a map: use max=n"),
    ("m = { * g }\ng = (1 => bool // g)", "m root", "recursive group|not supported"),
    ("m = { * (1 => bool // 1 => tstr) }", "m root", "second entry with this key"),
    ("m = [? (a: bool, * b: bool), c: bool]", "m root", "repeated item inside an optional group"),
    ("m = [a: uint .bits (64..70)]", "m root", "no bit that fits"),
    ("m = [a: (uint .size 1) .bits (8 / 9)]", "m root", "no bit that fits"),
    ("m = [a: int .bits 1]", "m root", ".bits: only for uint"),
    ("m = [a: uint .bits tstr]", "m root", ".bits: only for a choice of numbers"),
    ("m = [? a: uint .bits (0 / 2)]", "m root\nm.a default=2", "out of the limits"),
    ("m = [a: uint .and tstr]", "m root", ".and: not for these types"),
    ("m = [a: (0..5) .and (6..9)]", "m root", "no value"),
    ("m = [a: (0 / 5) .and (1..4)]", "m root", "no value"),
    ("m = [a: (tstr .size 4) .and (tstr .size 5)]", "m root", "no size"),
    ("m = [a: [x: bool] .and ({ + any => any })]", "m root", "only for a map"),
    ("m = [a: &x]\nx = uint", "m root", "& is only for a group"),
    ("m = [a: bool .feature \"x\"]", "m root\n.feature without=y", "unknown feature: y"),
    ("m = [a: bool .feature \"x\"]", "m root\n.feature without=x", "unknown or unused|no root|unknown"),
    ("m = [a: ~x]\nx = bool", "m root", "~ is only for a tag"),
    ("m = { 1 => bool, * k => any }\nk = 5", "m root", "m.k: type not supported"),
    ("m = { 1 => g }\ng = { 2 => bool, * int => int }", "m root", "g.int: the other entries"),
    ("m = { g }\ng = (a: bool, h)\nh = (b: bool // g)", "m root", "recursive group|alternatives"),
    ("m = [* uint]", "m root", "m: list: use max=n"),
    ("m = [* r]\nr = [* bool]", "m root max=3\nr max=3", "r: not for a rule"),
    ("m = [* bool]", "m max=3", "not for a rule"),
    ("m = uint", "m root skip", "not for a rule"),
    ("m = uint", "m root max=3", "max: not a list"),
    ("m = (1 => bool)", "m root", "not supported"),
    ("m = [* (a: int, b: tstr)]", "m root", "use max=n"),
    ("m = [* (? a: int, ? b: tstr)]", "m root max=2", "cannot be empty"),
    ("m = [* (a: int, ? b: int)]", "m root max=2", "b: also accepts the item after it"),
    ("m = [* (a: int, ? b: tstr), c: tstr]", "m root\nm.v0 max=2", "b: also accepts the item after it"),
    ("m = [* (a: int, b: tstr), c: int, d: tstr]", "m root\nm.v0 max=2", "v0: also accepts the item after it"),
    ("m = [* a: int, b: int]", "m root\nm.a max=2", "a: also accepts"),
    ("m = [* a: 0..9, ? b: bool, c: 5]", "m root\nm.a max=2", "a: also accepts"),
    ("m = [* (a: int / null), ? b: null]", "m root\nm.v0 max=2", "v0: also accepts"),
    ("m = [? a: int, b: tstr] / [x: int, y: tstr]", "m root", "also accepts"),
    ("m = [? a: int, b: tstr] / [x: tstr]", "m root", "also accepts"),
    ("m = [* (a: int, b: tstr)] / [x: int, y: tstr]", "m root\nm.m-v0 max=2", "also accepts"),
    ("m = [? a: int, (0, b: int // 1, c: int, d: int)]", "m root", "a: also accepts"),
    ("m = [? a: bstr, b: bstr, ? c: int]", "m root", "a: also accepts"),
    ("m = [+ (0, a: int // 0, b: int, c: int)]", "m root max=2", "also accepts"),
    ("m = [+ (0, a: tstr // 0, b: int)]", "m root max=2", "same name or number"),
    ("m = [? a: int, b: tstr]", "m root\nm.b skip", "skip is not supported"),
    ("m = [? a: int, b: tstr, * any]", "m root", "any is not supported"),
    ("m = [x: [* (a: int, b: g)]]\ng = [* (c: int, b: m)]", "m root\nm.x max=2\ng max=2\nm-x-entry.b max=2", "not for a rule"),
    ("m = 5 / a\na = b\nb = bool\nc = m", "m root max=3", "not for a rule"),
    ("m = a / b\na = 0\nb = 1", "m root", "also the name of the enum"),
    ("m = bstr .cbor bool / bstr", "m root", "also accepts"),
    ("m = bstr .cbor bool / bstr .size 1", "m root", "also accepts"),
    ("m = [a: uint, * uint]", "m root", "use max=n"),
    ("m = [? a: uint, * uint]", "m root\nm.v1 max=2", "a: also accepts"),
    ("m = [a: uint, * uint]", "m root\nm.v1 raw", "repeated items of an array"),
    ("m = [a: uint, ? (b: uint, * c: uint)]", "m root", "repeated item inside an optional group"),
    ("m = { ? (a: bool, ? b: 0..9) }", "m root\nm.b default=1", "default: not inside an optional group"),
    ("m = { ? (a: bool, ? b: ta-uint8) }", "m root\nm.b max=3", "not for an optional typed array inside"),
    ("m = { ? (a: bool, ? b: [* int] / null) }", "m root\nm.b max=3", "null is not supported for a list"),
    ("m = { ? (a: bool, * b: bool) }", "m root", "repeated item inside an optional group"),
    ("m = { * (int / bool) => uint }", "m root max=2", "only integers and strings"),
    ("m = { * k => uint }\nk = tstr / [a: int]", "m root max=2", "only integers and strings"),
    ("m = [? (a: bool, ? b: bool, c: bool)]", "m root", "optional inside an optional group"),
    ("m = [? (a: bool, b: bool), * c: bool]", "m root\nm.c max=2", "a: also accepts"),
    ("m = { ? (a: bool, b: bool) }", "m root strict\nm.a use", "strict"),
    ("m = { ? (a: int / null, b: bool), b: int }", "m root", "second entry"),
    ("m = [a: uint .le 1.5]", "m root", "limit with decimals"),
    ("m = [a: tstr .le 5]", "m root", "not for this type"),
    ("m = [a: uint .le tstr]", "m root", "limits not supported"),
    ("m = [a: (int .ge 5) .lt 5]", "m root", "no value"),
    ("m = [a: (float .ge 5.0) .lt 5.0]", "m root", "no value"),
    ("m = [a: uint .eq uint]", "m root", "only for a value"),
    ("m = [a: uint .ne uint]", "m root", ".ne: only for"),
    ("m = [a: bool .ne true]", "m root", ".ne: only for"),
    ("m = [a: (5..5) .ne 5]", "m root", "no value"),
    ("m = [a: tstr .ne \"" + "a" * 260 + "\"]", "m root", "too long"),
    ("m = [a: \"x\" .cat 5]", "m root", "not supported"),
    ("m = [a: bool, b: int]", "m root\nm.a skip\nm.b skip", "all the fields are skipped"),
    ("m = [a: number .gt 300]", "m root\nm.a type=u8", "no value"),
    ("m = [? a: (uint .le 4) .default 5]", "m root", "out of the limits"),
    ("m = [a: number .le 5 / 5.5 / 4]", "m root\nm-a.v0 type=i8", "also accepts|use type"),
    ("m = [g]\ng = (a: uint, h)\nh = (b: uint, g)", "m root", "recursive group"),
    ("m = [a: l<uint>]", "m root", "unknown generic"),
    ("m = [a: l<uint>]\nl<a, b> = [x: a, y: b]", "m root", "2 parameters"),
    ("m = [a: l<uint>]\nl<a> = [x: a, ? y: l<[a]>]", "m root", "without end"),
    ("m = [a: uint]\nm = [b: uint]", "m root", "second definition"),
    ("m = [a: $x]", "m root", "not supported"),
    ("m = [a: 5...5]", "m root", "no value in the limits"),
    ("m = [a: number]", "m root", "use type=f32"),
    ("m = [a: [* int]]", "m root\nm.a bits=u8", "unsigned"),
    ("m = [a: [* 8..20]]", "m root\nm.a bits=u8", "too small"),
    ("m = [a: [* uint]]", "m root\nm.a bits=8", "bits is one of"),
    ("m = [a: [x: r], b: r2]\nr = uint\nr2 = [y: r]", "m root\nr2 name=m_a", "same C name|two structures"),
    ("m = [a: uint, b: uint]", "m root\nm.a skip", "after a skipped item"),
    ("m = [a: l]\nl = [* l]", "m root\nm.a max=2", "its options are on the rule l"),
    ("m = [0, a: int] / m", "m root", "a choice that contains itself"),
    ("m = [a: x]\nx = y / [0]\ny = x / [1]", "m root", "a choice that contains itself"),
    ("m = [x: m] / [x: m, y: m]", "m root", "also accepts"),
    ("m = [a: #6.1(uint / null)]", "m root", "null is not supported inside"),
    ("m = [a: #7.30]", "m root", "not supported"),
    ("m = [a: [* 5]]", "m root\nm.a max=3", "list of nothing"),
    ("m = [a: tstr .cbor uint]", "m root", "not supported"),
    ("m = [? a: #6.1(uint)]", "m root\nm.a default=1", "only for an optional"),
    ("m = [? a: 1 / 5]", "m root\nm.a default=2", "out of the limits"),
    ("m = [a: #6.1(uint) / #6.1(bool / uint)]", "m root", "also accepts"),
    ("m = { k => c }\nk = 0\nc = x / y\nx = 0..5\ny = 5..9", "m root", "x also accepts y"),
    ("m = { ? k => [* uint] / null }\nk = 0", "m root\nm.k max=2", "null is not supported"),
    ("m = { ? k => 0..4294967296 }\nk = 0", "m root\nm.k default=4294967296", "beyond 32 bits"),
    ("m = { k-int => uint }\nk-int = 0", "m root", "cannot be a C name"),
    ("m = { a-x => uint, b-x => uint, a_x: uint }\na-x = 0\nb-x = 1", "m root", "same C name.*a_x"),
    ("m = { k => uint }\nk = 0", "m root\nm.j skip", "unknown or unused"),
    ("m = { k => uint }\nk = 0", "m root\nm.k cstr", "cstr: not for this type"),
    ("m = { k => uint }\nk = 0", "m root\nm.k big", "options"),
    ("m = { k => bstr .size (1..4) }\nk = 0", "m root\nm.k inline", "only for a fixed size"),
    ("m = { ? k => uint }\nk = 0", "m root strict", "strict"),
    ("m = { k => uint }\nk = 0 ;@ default=1", "m root", "only for an optional"),
    ("m = { ? k => 5..9 }\nk = 0 ;@ default=1", "m root", "out of the limits"),
    ("m = {\n  k => uint\n} ;@ json=a\nk = 0", "m root", "annotation without"),
    ("m = { k => uint }\nk = 0 ;@ jsn=a", "m root", "options"),
    ("m = { k => uint }\nk = 0", "m strict", "no root"),
    ("m = { k => uint }\nk = 0", "m root raw", "not for a rule"),
    ("m = { k => uint }\nk = 0", "m root\nm.k.value type=u8", "unknown or unused"),
    ("m = { k => uint }\nk = 0 ;@ value.type=u8", "m root", "unknown field"),
    ("m = { k => uint }\nk = 0 ;@ type=u8 type=u16", "m root", "options|twice"),
    ("m = { k => e }\nk = 0\ne = x / y\nx = 0 ;@ max=3\ny = 1", "m root", "only json="),
    ("m = { k => uint }\nk = 0", "m root\nm.k type=u7", "type is one of"),
    ("m = { k => uint }\nk = 0", "m root\nm.k type=i8", "not for this type"),
    ("m = { k => tstr }\nk = 0", "m root\nm.k type=u8", "not for this type"),
    ("m = { k => 0..40 }\nk = 0", "m root\nm.k type=u16", "not smaller"),
    ("m = { k => r }\nk = 0\nr = uint", "m root\nr type=u8\nm.k type=u16", "not smaller"),
    ("m = { k => 300..9000 }\nk = 0", "m root\nm.k type=u8", "no value"),
    ("m = { k => 1..18446744073709551615 }\nk = 0", "m root", "beyond 64 bits"),
    ("m = { k => 0..99999999999999999999 }\nk = 0", "m root", "beyond 64 bits"),
    ("m = { ? k => true }\nk = 0", "m root\nm.k default=true", "only false"),
    ("m = { k => tstr }\nk = 0", "m root\nm.k cstr", "use root=enc"),
    ("m = { k => tstr }\nk = 0", "m root=dec\nm.k cstr", "use root=enc"),
    ("m = { k => [* r] }\nk = 0\nr = { j => s }\nj = 0\ns = [a: tstr]", "m root\nm.k max=2\ns.a cstr", "use root=enc"),
    ("m = { k => uint }\nk = 0", "m root=no", "root=enc or root=dec"),
])
def test_errors(cddl, options, error):
    with pytest.raises(SystemExit, match=error):
        compile_(cddl, options)


def test_secret_in_others():
    with pytest.raises(SystemExit, match="the JSON cannot hide it"):
        ucddl.Compiler("m = { 1 => bool, * tstr => r }\nr = [p: tstr]", "m root\nm.tstr max=3\nr.p secret", "t").generate("x", names=True)


def test_type(capsys):
    cddl = "m = { k-a => r, k-b => [* r], k-c => int }\nk-a = 0\nk-b = 1\nk-c = 2\nr = uint"
    h, _ = compile_(cddl, "m root\nm.k-b max=4")
    assert "uint64_t a;" in h and "uint64_t b[4];" in h
    err = capsys.readouterr().err
    assert "m.k-a: uint64_t" in err and "m.k-b.value: uint64_t" in err and "k-c" not in err
    h, _ = compile_(cddl, "m root\nr type=u16\nm.k-b max=4\nm.k-b.value type=u8\nm.k-c type=i16")
    assert "uint16_t a;" in h and "uint8_t b[4];" in h and "int16_t c;" in h
    h, _ = compile_(cddl, "m root\nr type=u64\nm.k-b max=4")
    assert "uint64_t a;" in h and not capsys.readouterr().err


def test_direction():
    """Only the handlers that each direction needs."""
    h, c = compile_("m = { k => r, j => s }\nk = 0\nj = 1\nr = [a: tstr]\ns = [b: bool]\nn = { i => s, l => int }\ni = 0\nl = 1",
                    "m root=enc\nr.a cstr\nn root=dec")
    assert "// m: encoder only" in h and "// r: encoder only" in h and "// s\n" in h and "// n: decoder only" in h
    assert {w for w in re.findall(r"ucddl_(?:enc|dec)_(?!fn\b)\w+", c)} == {
        "ucddl_enc_cstr", "ucddl_enc_msg", "ucddl_enc_bool", "ucddl_enc_maps", "ucddl_enc_arrays",
        "ucddl_dec_msg", "ucddl_dec_bool", "ucddl_dec_int", "ucddl_dec_maps", "ucddl_dec_arrays"}
    _, c = compile_("m = { k => bool }\nk = 0", "m root=dec")
    assert "tables = { lim, sub, NULL, dec }" in c and "ucddl_dec_map," in c
    # Maps encoded, arrays decoded: the handler of each form on its own
    _, c = compile_("m = { k => bool }\nk = 0\nn = [a: bool]", "m root=enc\nn root=dec")
    assert {w for w in re.findall(r"ucddl_(?:enc|dec)_(?:map|array)\w*", c)} == {"ucddl_enc_map", "ucddl_dec_array"}


# The same message, written with more constructs
@pytest.mark.parametrize("cddl, plain, options", [
    ("m = [g, c: bool]\ng = (a: uint .size 1, h)\nh = (b: tstr)", "m = [a: uint .size 1, b: tstr, c: bool]", ""),
    ("m = [(a: bool, b: int), ~r]\nr = [c: tstr]", "m = [a: bool, b: int, c: tstr]", ""),
    ("m = { g, $$more, * int => any }\ng = (k-a => bool)\n$$more //= (k-b => int)\nk-a = 0\nk-b = 1",
     "m = { k-a => bool, k-b => int }\nk-a = 0\nk-b = 1", ""),
    ("m = { 0 => bool, 7: int, $$more }", "m = { k0 => bool, k7 => int }\nk0 = 0\nk7 = 7", ""),
    ("m = [bool, r, * any]\nr = [x: bool]", "m = [v0: bool, r: r]\nr = [x: bool]", ""),
    ("m = [a: 0...10, b: lo..hi, c: 3 / 1 / 2, d: text]\nlo = 2\nhi = 9".replace("lo..hi", "2..hi"),
     "m = [a: 0..9, b: 2..9, c: 1..3, d: tstr]", ""),
    ("m = [a: [x: bool], b: uint .size 1 / tstr / null]",
     "m = [a: m-a, b: m-b / null]\nm-a = [x: bool]\nm-b = m-b-v0 / tstr\nm-b-v0 = uint .size 1", ""),
    ("m = [a: $x]\n$x /= uint .size 1\n$x /= tstr", "m = [a: x]\nx = x-v0 / tstr\nx-v0 = uint .size 1", ""),
    ("m = [a: l<bool>, b: p<int, l<bool>>]\nl<t> = [* t]\np<t, u> = [x: t, y: u]",
     "m = [a: l-bool, b: p-int-l-bool]\nl-bool = [* bool]\np-int-l-bool = [x: int, y: l-bool]", "m.a max=2\np-int-l-bool.y max=3"),
])
def test_same_code(cddl, plain, options):
    options = "m root\n" + options
    assert body(compile_(cddl, options)) == [re.sub(r"//\s*(\S+)$", r"// \1", t, flags=re.M) for t in body(compile_(plain, options))] \
        or body(compile_(cddl, options))[0].replace("$", "") == body(compile_(plain, options))[0]


@pytest.mark.parametrize("cddl, options, member, forms", [
    ("m = #6.18(r)\nr = [a: bool]", "", "struct t_r value;", "TAG MSG BOOL ARRAY"), ("m = bstr .cbor r\nr = [a: bool]", "", "struct t_r value;", "CBOR MSG BOOL ARRAY"),
    ("m = r\nr = [a: bool]", "", "struct t_r value;", "INNER MSG BOOL ARRAY"), ("m = #6.70000(#6.2(bool))", "", "bool value;", "TAG WRAP BOOL"),
    ("m = #6.1(uint) / null", "type=u32", "bool has_value;", "INNER WRAP TAG UINT"), ("m = [* int]", "max=9", "int32_t value[9];", "INNER LIST INT"),
    ("m = { * int => r }\nr = [a: bool]", "max=9", "struct t_m_value value[9];", "INNER LIST INT MSG BOOL ARRAY"), ("m = uint", "type=u8", "uint8_t value;", "INNER UINT"),
    ("m = [* 0..9]", "bits=u16", "uint16_t value;", "INNER BITS"), ("m = bstr .size 4", "inline", "uint8_t value[4];", "INNER BYTES"),
    ("m = ta-uint16le", "max=300", "uint16_t value[300];", "INNER TYPED"), ("m = any", "raw", "struct ucddl_view value;", "INNER RAW"),
    ("m = a / b\na = 0\nb = 1", "name=x", "uint8_t value;", "INNER UINT"), ("m = float", "type=f32", "float value;", "INNER FLOAT"),
    ("m = 1 / 5", "", "uint8_t value;", "INNER ENUM"), ("m = #6.1(5)", "", "uint8_t unused;", "TAG FIXED")])
def test_value_roots(cddl, options, member, forms):
    """Only the handlers that they need."""
    h, c = compile_(cddl, f"m root {options}")
    assert f"\t{member}" in h
    assert set(re.findall(r"\tK_(\w+),", c)) == set(forms.split())


def test_names_of_value_roots(capsys):
    h, c = compile_("m = #6.18(r)\nl = [* r]\nr = [a: bool]", "m root\nr root\nl root max=3", names=True)
    assert h.count("extern const struct ucddl_names t_r_names;") == 1 and "#define t_m_names t_r_names\n" in h
    assert "\nconst struct ucddl_names t_r_names = " in c and "\nconst struct ucddl_names t_l_names = " in c and not capsys.readouterr().err
    h, _ = compile_("m = bool", "m root", names=True)
    assert "extern const struct ucddl_names" not in h and "no names in this root" in capsys.readouterr().err


def test_choice_inside_a_group():
    """Also optional, and the options of the structure apply to each alternative, before those of the group."""
    h, _ = compile_("m = { g, * int => any }\ng = (1 => uint, h, 4 => uint)\nh = (2 => bool // 3 => bool)", "m root\ng.k1 type=u8\nm.k4 type=u8\ng.k4 type=u16")
    assert "0: v0, 1: v1\n" in h and h.count("uint8_t k1;") == h.count("uint8_t k4;") == 2
    h, _ = compile_("m = { 0 => bool, ? g }\ng = (1 => bool, (2 => bool // 3 => bool))")
    assert "0: v0, 1: v1, 2: v2\n" in h


@pytest.mark.parametrize("cddl, plain", [
    ("m = { * (1 => bool // 2 => tstr), * int => any }", "m = { ? 1 => bool, ? 2 => tstr }"),
    ("m = { 0 => bool, * $$g, * $$none }\n$$g //= (1 => bool, 2 => bool)\n$$g //= (h)\nh = (3 => bool // 4 => bool)", "m = { 0 => bool, ? (1 => bool, 2 => bool), ? 3 => bool, ? 4 => bool }"),
    ("m = { &(k-a: 1) => c }\nc = &(red: 0, green: 5)", "m = { m-k-a => c }\nm-k-a = 1\nc = red / green\nred = 0\ngreen = 5"),
    ("m = [a: (uint .size 1) .within int, b: ~t, c: uint .bits (0 / 1 / 2)]\nt = #6.1(bool)", "m = [a: uint .size 1, b: bool, c: 0..7]"),
    ("m = [a: (0..9) .and (5..20), b: uint .and (0..9), c: (bstr .size (2..9)) .and (bstr .size (0..4)), d: (1 / 5 / 9) .and (2..20), e: (int .gt -5) .and (int .lt 5)]",
     "m = [a: 5..9, b: 0..9, c: bstr .size (2..4), d: 5 / 9, e: -4..4]"),
    ("m = [a: (0..20) .and (number .lt 4.0), c: (0..20) .and (number .ge 4.5), d: int .and uint, e: (0.0..9.0) .and (float .lt 5.0)]",
     "m = [a: 0..3, c: 5..20, d: uint, e: 0.0...5.0]"),
    ("m = { k => p<tstr, bool>, ? 2 => p<tstr, bool> } / [tstr .feature \"j\"]\nk = p<\"key\", 1>\np<a, b> = j<a> / c<b>\nj<a> = a .feature \"j\"\nc<a> = a .feature \"c\"",
     "m = { k => bool, ? 2 => bool }\nk = 1"),
])
def test_same_code_with_controls(cddl, plain):
    options = "m root" + ("\n.feature without=j" if ".feature" in cddl else "")
    h, c = body(compile_(cddl, options, names=True))
    assert [h, c] == body(compile_(plain, names=True))


def test_label_is_the_field():
    """&(label: n): the label names the field, also when a rule has this name, when another map gives it another
    value, or when the rule has a dash."""
    cddl = "my-req = { &(done: 0) => [* done], ? &(cfg: 1) => uint, ? &(send-every: 2) => uint }\n" \
           "my-reply = { &(cfg: 3) => uint }\ndone = [x: bool]"
    options = "my-req root\nmy-reply root\nmy-req.done max=2\nmy-req.cfg type=u8\nmy-req.send-every type=u32\nmy-reply.cfg type=u16"
    h, _ = compile_(cddl, options)
    assert "struct t_done done[2];" in h and "uint8_t cfg;" in h and "uint32_t send_every;" in h
    assert "uint16_t cfg;" in h         # my-reply


def test_number_and_integer():
    c = ucddl.Compiler("m = [a: (number .gt 4.0) .and (0..20)]", "m root", "t")
    kind = c.fields("m")[1][0].kind
    assert (kind.kind, kind.low, kind.high) == ("UINT", 5, 20)


def test_not_empty():
    """At least one entry: checked only if nothing is required."""
    ne = "\nne<t> = (t) .and ({ + any => any })"
    for cddl in ("m = { + (1 => bool // 2 => bool) }", "m = ne<{ ? 1 => bool, ? 2 => bool }>" + ne, "m = ne<x>\nx = { ? 1 => bool }" + ne, "m = [a: ne<{ ? 1 => bool }>]" + ne):
        h, c = compile_(cddl)
        assert "enc_some" in c and "dec_some" in c and "struct t_m {" in h and "struct t_ne" not in h
    _, c = compile_("m = ne<{ 1 => bool }>" + ne)
    assert "_some" not in c
    h, _ = compile_("m = ne<x>\nx = { ? 1 => uint }" + ne, "m root\nx.k1 type=u8")
    assert "uint8_t k1;" in h


def test_not_checked(capsys):
    compile_("m = [a: tstr .regexp \"[a-z]\"]\nn = [b: tstr .regexp \"[a-z]\"]")
    assert capsys.readouterr().err == "warning: m.a: .regexp is not checked\n"
    compile_("m = { 0 => bool, + (1 => bool // 2 => bool) }")
    assert "not checked that there is one" in capsys.readouterr().err


def test_constant_in_two_enums():
    h, _ = compile_("m = [a: x, b: y, c: z]\nx = p / q\ny = q / r\nz = p / r\np = 0\nq = 1\nr = 2")
    assert h.count("\tT_Q,") == 1 and "// T_Q: enum t_x\n\nenum t_y {\n\tT_R = 2,\n" in h and "enum t_z {" not in h


def test_optional_in_a_group():
    h, c = compile_("m = { ? g, d: bool }\ng = (a: bstr, ? b: (0..9) .default 5, ? e: [* 1..40], ? (x: bool, ? y: bool))", "m root\ng.e bits=u64")
    assert all(f"bool has_{x};" in h for x in ("g", "b", "e", "x", "y")) and "has_a" not in h and "INNER" in c
    # Nothing required, or one field only: no flag for the group. Nor without the fields that it needs
    for cddl, options in ("m = { ? (? a: bool, ? b: bool) }", ""), ("m = { ? (a: bool), ? b: bool }", ""), ("m = { ? (c: bool, ? a: bool, ? b: bool) }", "\nm.c skip"):
        h, c = compile_(cddl, "m root" + options)
        assert "has_a" in h and "has_b" in h and "has_c" not in h and "INNER" not in c, cddl
    # As before if the group has no optional fields
    assert "INNER" not in compile_("m = { ? (a: bool, b: bool) }", "m root")[1]


def test_keys_of_several_types():
    h, _ = compile_("m = { * (int / tstr) => bool }\nn = [{ * k => bool }]\nk = tstr / a / b\na = -1\nb = 5", "m root max=2\nn root\nn.v0 max=2\nm-key.int name=number")
    assert "struct t_m_key key;" in h and "int32_t number;" in h and "struct t_k key;" in h


def test_null_with_a_name():
    for names in "[a: int / nothing, b: no / tstr]\nnothing = null\nno = nothing", "[a: int / null, b: null / tstr]":
        _, c = compile_(f"m = {names}", "m root")
        assert (one := c.partition("enum")[2]) and "F_NULL" in one
        first = one if "nothing" in names else first
    assert one == first


def test_parentheses_of_a_root():
    for m in "(0.5..1.5) .within float", "(0.5..1.5)", "((0.5..1.5) .within float) .within number":
        h, c = compile_(f"m = {m}", "m root type=f32")
        assert "float value;" in h and "GROUP" not in c, m


def test_repeated_groups():
    _, c = compile_("m = [+ (a: uint .size 1, b: tstr)]", "m root max=4")
    assert "SEQ" in c and "GROUP" in c and "REPEAT" in c
    # Not a group
    for cddl, same in ("[+ (tstr)]", "[+ tstr]"), ("[+ g]\ng = (a: tstr)", "[+ tstr]"):
        one, two = (compile_(f"m = {x}", "m root max=4")[1].partition("enum")[2] for x in (cddl, same))
        assert one == two
    # The simple forms if they are enough
    _, c = compile_("m = [a: bool, ? b: bool, ? (c: bool, d: bool)]\nn = [a: bool, 2* tstr]", "m root\nn root\nn.v1 max=3")
    assert "SEQ" not in c and "REPEAT" not in c
    # Names: of the group, of the constants if several have the same type. Options in the array, the group and the items
    h, _ = compile_("m = [* (a: uint, b: uint), c: tstr]\nn = [+ g]\ng = (x: uint, y: tstr)", "m root\nm.v0 max=2\nm.a type=u8\nm-v0-entry.b type=u16\nn root max=5\ng.x type=u32")
    assert "uint8_t a;" in h and "uint16_t b;" in h and "uint32_t x;" in h and "struct t_g_entry value[5];" in h
    h, _ = compile_("m = [+ (k // l)]\nk = (p, bool // q, bool)\nl = (r, tstr)\np = 0\nq = 1\nr = 2", "m root max=2\nm-entry.2 name=s")
    assert "0: p, 1: q, 2: s" in h
    h, _ = compile_("m = [+ (p, bool // q, int, int)]\np = 0\nq = 1", "m root max=2")
    assert "0: p, 1: q" in h


def test_too_large(tmp_path):
    """The offsets have 16 bits."""
    for n, ok in (120, True), (140, False):
        h, c = compile_("m = [a: [* [* bstr .size 255]]]", f"m root\nm.a max={n}\nm.a.value max=2\nm.a.value.value inline")
        (tmp_path / "x.h").write_text(h)
        (tmp_path / "x.c").write_text(c)
        r = subprocess.run(["cc", "-fsyntax-only", f"-I{HERE.parent / 'src'}", tmp_path / "x.c"], capture_output=True, text=True)
        assert (r.returncode == 0) == ok and ("use a smaller max" in r.stderr) != ok, r.stderr


def test_no_names():
    """In the JSON, these are plain arrays: the place of a field changes."""
    for m in "* (a: bool, b: int), c: tstr", "x: bool, (0, a: bool // 1, b: int, c: int), y: bool", "x: bool, ? y: int, z: tstr":
        _, c = compile_(f"m = {{ k: [{m}], * int => any }}\nn = [\n k: bool ;@ json=other\n]", "m root\nn root\nm-k.v0 max=2" if "*" in m else "m root\nn root", names=True)
        assert "t_n_names" in c and "t_m_k" not in c.partition("ucddl_name ")[2], m
    _, c = compile_("m = [k: [* (a: bool, b: int)], l: bool]", "m root\nm.k max=2", names=True)
    assert '{ "k", { NULL }, 0, UCDDL_N_VALUE, 0 }' in c


def test_counted():
    """The number of items says if the optional one is there."""
    for m in "? a: uint, (0, b: bool // 1, c: bool)", "? a: uint, (0, b: bool // 1, c: int)", "? a: uint, 2*2 (b: uint, c: uint)", "? a: uint, (0, b: bool, c: bool // 1, d: tstr, e: int)":
        compile_(f"m = [{m}]", f"m root\n{'m.v1 max=2' if '*' in m else ''}")


def test_root_group():
    cddl = "m = (a: uint, ? b: tstr)\nn = [m, c: bool]\no = m"
    h, c = compile_(cddl, "m root\nm.a type=u8\nn root")
    _, named = compile_("m = (a: bool, b: int)\nn = [m]", "m root\nn root", names=True)
    assert "t_n_names" in named and "t_m_names" not in named
    assert "struct t_m {" in h and h.count("uint8_t a;") == 2 and "bool c;" in h and "GROUP" in c and "SEQ" in c


def test_secret_without_names():
    for m in "a: tstr, ;@ secret\n ? b: bool, c: int", "b: bool,\n * g ;@ max=2\n":
        _, c = compile_(f"m = [x: s]\ns = [\n {m}]\ng = (\n a: tstr, ;@ secret\n b: bool\n)", names=True)
        assert '{ "x", { NULL }, 0, UCDDL_N_SECRET, 0 }' in c, m
    # Items at fixed places then a list: names by position, only a is secret
    _, c = compile_("m = [x: s]\ns = [\n a: tstr, ;@ secret\n 2* b: bool ;@ max=3\n]", names=True)
    assert "{ NULL, { NULL }, 0, UCDDL_N_SECRET, 0 },\n\t{ NULL, { NULL }, 0, UCDDL_N_VALUE, 0 }," in c and "UCDDL_NAMES_TUPLE" in c


def test_same_end_of_names():
    h, c = compile_("m = { a-x => bool, b-x => bool, b-y => bool, * int => any }\na-x = 0\nb-x = 1\nb-y = 2", names=True)
    assert "bool a_x;" in h and "bool b_x;" in h and "bool b_y;" in h and '"a-x"' in c and '"b-y"' in c


def test_mask():
    h, c = compile_("m = [a: uint .bits b, ? c: uint .bits (1 / 40)]\nb = &(\n  x: 0, ;@ json=first\n  y: 2\n)", "m root\nm.c default=2")
    assert "enum t_b {" in h and "uint8_t a;\t\t// bits: enum t_b" in h and "uint64_t c;" in h and "\tT_Y = 2," in h and "dec_mask" in c
    _, c = compile_("m = [a: b]\nb = &(\n  x: 0, ;@ json=first\n  y: 1\n)", names=True)
    assert '"first",' in c and '"y",' in c


def test_empty_string():
    h, _ = compile_("m = bstr .cbor r / bstr .size 0\nr = [a: bool]")
    assert "0: v0, 1: nothing\n" in h and "struct t_r v0;" in h and "view" not in h


def test_list_of_a_choice():
    h, _ = compile_("m = [a: [+ (tstr / int)]]", "m root\nm.a max=2")
    assert "struct t_m_a_entry a[2];" in h


def test_skipped_entries():
    cddl = "m = { 1 => bool, * l => v,\n* tstr => bstr\n}\nl = int / tstr\nv = any"
    h, _ = compile_(cddl, "m root\nm.tstr skip", names=True)
    assert "tstr" not in h
    assert body(compile_(cddl.replace("=> bstr", "=> bstr ;@ skip"), "m root")) == body(compile_("m = { 1 => bool }"))


def test_key_names():
    cddl = """m = { g, p<bool>, "1 %": uint, -3: bool, kid: bool, other-id: bool, k-long => bool } ; kid: a text, not the constant
g = (
  "x y": uint, ;@ type=u8
)
p<t> = (t: t)
kid = 4
k-long = "serial number" ;@ name=sn
"""
    h, c = compile_(cddl, "m root\nm.k1 type=u16 name=percent", names=True)
    assert "uint8_t x_y;" in h and "uint16_t percent;" in h and "bool t;" in h and "bool k_3;" in h and "bool kid;" in h
    assert "bool other_id;" in h and "bool sn;" in h
    assert "// keys: 63782079 6174 63312025 22 636b6964 686f746865722d6964 6d73657269616c206e756d626572" in c
    _, c = compile_("m = { 0: bool, 255: bool }", "m root")
    assert "_keys" not in c


@pytest.mark.parametrize("cddl", [
    "m = { t: 0 } / { t: 1 }", "m = { t: 0 // t: 1 }", "m = [0, bool] / [1, bool]", "m = [0, bool // 1, bool]", "m = [bool, x: 1 / 5] / [bool, 3]",
    "m = bstr .cbor bool / bstr .size 0", "m = bstr .size 0 / bstr .cbor [x: bool]", "m = { a: bool } / { b: bool }", "m = { ? t: 0, a: bool } / { t: 1 }", "m = [bool, bool] / [bool]", "m = 0..4 / 8 / -3..-1 / int2\nint2 = -9..-5",
    "m = tstr .size (0..3) / tstr .size (5..9) / \"abcd\"", "m = bstr .cbor 1 / bstr .cbor 2 / bstr .cbor bool", "m = x / y\nx = bool / 1\ny = 2 / \"a\"",
    "m = [c: int, ? a: int, b: tstr] / [c: tstr, b: int]", "m = [? a: int, b: tstr] / [x: bool]",
    "m = true / false", "m = 1.5 / 2.5", "m = 0.0...1.0 / 1.0..2.0", "m = 0.0..1.0 / 1.5", "m = #6.1(uint .size 1) / #6.2(uint .size 1) / #6.2(bool)", "m = [1*3 bool] / [4*5 bool]", "m = { t: x } / { t: y }\nx = 0 / 2\ny = 1 / 3",
])
def test_told_apart(cddl):
    _, c = compile_(cddl, "m root\nm.m-v0 max=3\nm.m-v1 max=5" if "*" in cddl else "m root", names=True)
    assert "FIRST" in c


def test_options_of_alternatives():
    """Those of the common fields apply to each one."""
    h, c = compile_("m = {\n  id: uint, ;@ type=u16\n  g,\n  n: uint\n}\ng = (\n  t: 0,\n  a: uint ;@ type=u8\n  //\n  t: 1,\n  b: bstr ;@ secret\n)",
                    "m root\nm.n type=u8\nm.m-v1 name=other", names=True)
    assert h.count("uint16_t id;") == h.count("uint8_t n;") == 2 and h.count("uint8_t a;") == 1 and "struct t_m_v1 other;" in h
    assert '"b", { NULL }, 2, UCDDL_N_SECRET' in c


def test_secret_in_one_alternative():
    """Same key with other content: what is secret in one of them, or inside it, is hidden."""
    cddl = "m = { t: 0, v: [p: bstr, q: bool] // t: 1, v: [r: bool] // t: 2, v: uint }"
    _, c = compile_(cddl, "m root\nm-v0-v.p secret\nm-v2.v type=u8", names=True)
    assert '{ "v", { NULL }, 2, UCDDL_N_SECRET, 0 }' in c


def test_generic_arguments_with_the_same_words():
    h, _ = compile_("m = [a: p<bool>, b: p<[bool]>]\np<t> = [x: t]")
    assert "struct t_p_bool a;" in h and "struct t_p_bool b;" not in h


def test_options_of_groups_and_generics():
    cddl = "m = [g, p<bool>, p<tstr>]\ng = (\n  a: uint, ;@ type=u8\n  b: uint ;@ type=u8\n)\np<t> = [\n  x: t, ;@ name=left\n]"
    h, _ = compile_(cddl, "m root\nm.b type=u16")
    assert "uint8_t a;" in h and "uint16_t b;" in h and "bool left;" in h and "view left;" in h


def test_bits_and_list():
    """The file can choose the other form."""
    cddl = "m = [\n  a: [* uint], ;@ bits=u32\n  b: [* uint .size 1] ;@ max=8\n]"
    h, _ = compile_(cddl, "m root")
    assert "uint32_t a;" in h and "uint8_t b[8];" in h
    h, _ = compile_(cddl, "m root\nm.a max=4\nm.a.value type=u8\nm.b bits=u16")
    assert "uint8_t a[4];" in h and "uint16_t b;" in h


def test_wide_range_with_type():
    h, _ = compile_("m = { k => -1..5000000000 }\nk = 0", "m root\nm.k type=i32")
    assert "int32_t k;" in h
    h, _ = compile_("m = [a: int, b: int, c: number, d: -1..5000000000]", "m root\nm.a type=i64\nm.c type=i64")
    assert "int64_t a;" in h and "int32_t b;" in h and "int64_t c;" in h and "int64_t d;" in h


def test_parser_numbers():
    """Not in the texts nor in the comments."""
    _, c = compile_('m = [a: 0x1f, b: "0x1f 0*", c: 0..0xff] ; 0x10')
    assert "K_FIXED" in c
    assert ucddl.Rules('a = 0x1f\nb = "0x1f 0*"').consts == {"a": 31}
    assert ucddl.literal(ucddl.single(ucddl.Rules('b = "0x1f 0*"').rules["b"].type)) == b"\x670x1f 0*"


def test_prelude():
    h, c = compile_("m = [a: time, b: tdate, c: encoded-cbor, d: null, e: nint]", "m root\nm.a type=u32")
    assert "uint32_t a;" in h and "view b;" in h and "// tag 24" in c and "int32_t e;" in h
    h, c = compile_("m = [a: decfrac, b: bigfloat, c: integer, d: unsigned, e: eb16]", "m root\nm.e raw\nunsigned.uint type=u32")
    assert "int32_t e10;" in h and "int32_t e2;" in h and h.count("int64_t m;") == 2 and "struct t_bigint bigint;" in h and all(f"// tag {n}" in c for n in (2, 3, 4, 5))
    h, _ = compile_("m = [a: decfrac]\ndecfrac = #6.4([e: 0..9, m: 0..9])", "m root")           # that of the CDDL
    assert "uint8_t e;" in h and "e10" not in h


@pytest.mark.parametrize("type_, c_type, options", [
    ("uint .lt 256", "uint8_t", ""), ("uint .le 256", "uint16_t", ""), ("int .ge -5", "int32_t", ""), ("int .le 5", "int64_t", "type=i64"),
    ("int .gt -5000000000", "int64_t", ""), ("int .ge 0", "uint16_t", "type=u16"), ("(int .ge -5) .lt lo", "int8_t", ""), ("float32 .le 10", "float", ""),
    ("number .ge 0", "uint8_t", "type=u8"), ("number .ge 0", "double", "type=f64"), ("(uint .size 2) .le 10", "uint8_t", ""), ("(0..9)", "uint8_t", "")])
def test_control_types(type_, c_type, options):
    h, _ = compile_(f"m = [a: {type_}]\nlo = 10", f"m root\nm.a {options or 'use'}")
    assert f"\t{c_type} a;" in h


@pytest.mark.parametrize("type_, limits", [("number .gt 4", (5, 255)), ("number .ge 4", (4, 255)), ("number .gt 4.5", (5, 255)), ("number .lt 4", (0, 3)),
                                           ("number .le 4.5", (0, 4)), ("number .lt 4.5", (0, 4))])
def test_limits_of_a_number(type_, limits):
    c = ucddl.Compiler(f"m = [a: {type_}]", "m root\nm.a type=u8", "t")
    kind = c.fields("m")[1][0].kind
    assert (kind.low, kind.high) == limits


def test_default_in_cddl():
    cddl = "m = [? a: c .default g, ? b: float64 .default 1.5, ? d: tstr .default \"x\", ? e: bool .default true, ? f: r]\nc = h / g\nh = 0\ng = 1\nr = (0..9) .default 3"
    h, c = compile_(cddl, "m root", names=True)
    assert "has_b;" in h and h.count("has_") == 1 and "t_c_values" in c       # a double: no room for it
    h, c = compile_("m = [? a: (0..9) .default 3]", "m root\nm.a default=4")
    assert "\t4,\n" in c and "has_" not in h


def test_optional_choice():
    h, _ = compile_("m = { a: bool, ? (t: 0, b: bool // t: 1) }")
    assert "0: v0, 1: v1, 2: v2" in h
    h, _ = compile_("m = [a: bool, ? g]\ng = ((0, tstr) // (1, x))\nx = [bool]", "m root\ng.0 name=s")
    assert "bool has_g;" in h and "struct t_g g;" in h
    for other, flag in (("bool", "has_b"), ("bool / null", "has_a_group")):
        h, _ = compile_(f"m = {{ ? (a: int / null, b: {other}) }}")
        assert f"bool {flag};" in h and "bool has_a;" in h
    h, _ = compile_("m = { a: bool, ? (b: bool), ? (? c: bool, ? d: bool) }")
    assert "has_b" in h and "has_c" in h and "has_d" in h


def test_typed_array_types():
    """Size and type in C of each tag, and the names that the CDDL defines itself."""
    names = [n for n in ucddl.PRELUDE if n.startswith("ta-")]
    assert len(names) == 23 and ucddl.PRELUDE["ta-sint16le"] == "#6.77(bstr)" and ucddl.PRELUDE["ta-float128le"] == "#6.87(bstr)"
    h, c = compile_("m = [" + ", ".join(f"f{t}: #6.{t}(bstr)" for t in ucddl.TYPED) + "]", "m root\n" + "\n".join(f"m.f{t} max=3" for t in ucddl.TYPED))
    sizes = {"uint8_t": 1, "int8_t": 1, "uint16_t": 2, "int16_t": 2, "uint32_t": 4, "int32_t": 4, "float": 4, "uint64_t": 8, "int64_t": 8, "double": 8}
    for tag, type_ in ucddl.TYPED.items():
        assert f"{type_} f{tag}[3];" in h and ucddl.Compiler.typed_size(tag) == sizes[type_]
        name, = (n for n in names if ucddl.PRELUDE[n] == f"#6.{tag}(bstr)")
        bits = re.search("[0-9]+", name)[0]
        assert sizes[type_] * 8 == int(bits) and type_[0] == {"u": "u", "s": "i", "f": "fd"[bits == "64"]}[name[3]]
    assert "_tag" not in c and "_wrap" not in c
    h, c = compile_("m = [a: ta-uint16le]\nta-uint16le = #6.69(bstr .size (0..10))", "m root\nm.a max=20")
    assert "uint16_t a[5];" in h
    h, c = compile_("m = [a: ta-uint16le]")
    assert "struct ucddl_view a;" in h and "_typed" not in c


def test_sha():
    """Comments and spaces do not count, annotations and options do."""
    sha = lambda c, o="m root": ucddl.digest(c, o)    # noqa: E731
    base = "m = { k => uint } ; a\nk = 0 ; b ;@ json=x\n"
    assert sha(base) == sha(base.replace("; a", ";   c; d").replace("b ;@", "e ;@"))
    assert len({sha(base), sha(base.replace("json=x", "json=y")), sha(base, "m root strict")}) == 3
    # Not a comment
    assert len({sha(f'm = {{ {k} => 0..{n} }}') for k in ('"a;b"', '"a;  b"', '"\\";b"', "'a;b'") for n in (5, 9)}) == 8
    assert sha("; it's\nm = 1") == sha("; \"\nm = 1")


def test_sha_in_cmake(tmp_path):
    """ucddl.cmake calculates it too."""
    cddl = [CDDL, 'm = { "a;b" => 0..5, "\\";  c" => 1 } ; it\'s "\n', "; é \"\nm = [ 'a;b', \"é\" ] ;; x ;@ root\n\n", 'm = 1 ; "']
    lines = ["cmake_minimum_required(VERSION 3.20)", "project(x NONE)", f"include({HERE.parent / 'tools' / 'ucddl.cmake'})"]
    for i, text_ in enumerate(cddl):
        (tmp_path / f"{i}.cddl").write_text(text_, encoding="utf-8")
        (tmp_path / f"{i}.h").write_text(f"// sha256 {ucddl.digest(text_, '')}\n")
        lines.append(f"ucddl_check({tmp_path}/{i}.cddl - {tmp_path}/{i}.h)")
    (tmp_path / "CMakeLists.txt").write_text("\n".join(lines))
    run_ = lambda: subprocess.run(["cmake", "-S", tmp_path, "-B", tmp_path / "b"], capture_output=True, text=True)     # noqa: E731
    r = run_()
    assert r.returncode == 0, r.stderr
    (tmp_path / "1.cddl").write_text(cddl[1].replace("0..5", "0..9"), encoding="utf-8")
    assert "run ucddl.py" in run_().stderr


def test_prelude_after_a_semicolon():
    h, _ = compile_('m = [ "a;b", t: tdate ]')
    assert "struct ucddl_view t;" in h


def test_div():
    compile_("m = [a: uint]", f"m root\nm.a type=u64 div=1{'0' * 19}")
    with pytest.raises(SystemExit, match="19 zeros"):
        compile_("m = [a: uint]", f"m root\nm.a type=u64 div=1{'0' * 20}")


def test_names_of_what_c_does_not_read():
    """The names cover the raw and skipped fields."""
    cddl = """m = { ? k-ip => [1* ip], ? k-row => [* row], ? k-r => r }
k-ip = 0
k-row = 1
k-r = 2
ip = bstr .size 4 / bstr .size 16
row = [seq: uint, 1* int]
r = [a: uint]
"""
    _, c = compile_(cddl, "m root\nm.k-ip raw\nm.k-row raw\nm.k-r skip", names=True)
    assert '{ "ip", ' in c and '{ "row", ' in c and "{ .sub = &t_r_names }" in c


# The same options at each place
SAME = """m = {{{0}
  ? k-a => r,{1}
  ? k-b => [* r],{2}
  ? k-c => {{ * 1..8 => [* r] }},{3}
  ? k-d => bstr .size 4,{4}
}}
k-a = 0{5}
k-b = 1{6}
k-c = 2{7}
k-d = 3
r = uint{8}
"""


def same(**notes):
    return SAME.format(*(f" ;@ {notes[n]}" if (n := f"_{i}") in notes else "" for i in range(9)))


def body(result):
    return [text.split("\n", 2)[2] for text in result]      # without the SHA-256


def test_options_in_cddl_or_file():
    want = body(compile_(same(), """m root strict name=msg
r type=u8
m.k-a use default=3 json=first div=10
m.k-b max=4
m.k-c max=8 name=lists
m.k-c.value max=5
m.k-c.value.value div=100
m.k-d inline secret
""", names=True))
    b = "max=8 name=lists value.max=5 value.value.div=100"
    for cddl in (same(_0="root strict name=msg", _1="use default=3 json=first div=10", _2="max=4", _3=b, _4="inline secret", _8="type=u8"),
                 same(_0="root strict name=msg", _5="use default=3 json=first div=10", _6="max=4", _7=b, _4="inline secret", _8="type=u8")):
        assert body(compile_(cddl, "", names=True)) == want
    assert "uint8_t a;" in want[0] and "UCDDL_N_DIV, 2" in want[1] and "UCDDL_N_SECRET" in want[1]


def test_file_wins():
    cddl = same(_0="root", _1="name=x default=3", _2="max=4", _3="raw", _4="inline", _5="name=y json=j", _8="type=u16")
    h, _ = compile_(cddl, "")
    assert "uint16_t x;" in h and "uint16_t b[4];" in h and "view c;" in h and "uint8_t d[4];" in h
    h, _ = compile_(cddl, "r type=u8\nm.k-a name=z\nm.k-b raw\nm.k-c max=2\nm.k-c.value max=3\nm.k-d use")
    assert "uint8_t z;" in h and "view b;" in h and "c[2];" in h and "uint8_t value[3];" in h and "view d;" in h


def test_annotations_for_another_program():
    """A rule that this program does not use, and values of a list that it does not decode."""
    cddl = same(_0="root", _2="max=4 value.type=u8", _3="skip", _8="type=u16") + "other = [a: [* uint]] ;@ name=o\n"
    h, _ = compile_(cddl, "m.k-b raw")
    assert "view b;" in h


def test_secret_rule():
    _, c = compile_("m = { k-a => sid / n, k-b => sid }\nk-a = 0\nk-b = 1\nsid = bstr ;@ secret\nn = 0..5", "m root\nm.k-a raw",
                    names=True)
    assert c.count("UCDDL_N_SECRET") == 2
