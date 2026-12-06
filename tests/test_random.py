# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Random CDDL files: ucddl.py, and its C code against cbor2. Same needs as test_ucddl.py.

    pytest test_random.py            # always the same files
    SEED=7 COUNT=100 pytest test_random.py
"""
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import cbor2

HERE = Path(__file__).parent
CORE = HERE.parent / "src"
sys.path.insert(0, str(HERE.parent / "tools"))

import ucddl  # noqa: E402
from test_ucddl import F, dumps  # noqa: E402

SEED, COUNT = int(os.environ.get("SEED", 1)), int(os.environ.get("COUNT", 40))
ABSENT = object()
I32 = 2**31
USER = r"[a-z]\d+|decfrac|bigfloat"       # name of a rule


class Type:
    """text: CDDL. value(): as the encoder writes it. bad: values refused. opts: options of the field, by suffix."""
    def __init__(self, text, value, bad=(), opts=None, number=None, is_list=False, cbor=None, list_inside=False):
        self.list_inside = list_inside      # empty: as absent
        self.text, self.value, self.bad, self.opts = text, value, list(bad), opts or {}
        self.number, self.is_list, self.cbor = number, is_list, cbor


def content(v):
    """Of a typed array or of a list: empty if it has no items."""
    return v.value if isinstance(v, cbor2.CBORTag) else v


class Part:
    """Of an array. need: never empty. hole: accepts any content. whole: types of a repeated group. width: fields."""
    def __init__(self, need, hole=False, whole=None, width=1):
        self.need, self.hole, self.whole, self.width = need, hole, whole, width


class Sequence(list):
    """Items of a root without a header."""


def encoded(v):
    return b"".join(map(dumps, v)) if isinstance(v, Sequence) else dumps(v)


def indefinite(r, v, chance, strings=True):
    """Encoded, some lengths are indefinite."""
    again = lambda x: indefinite(r, x, chance, strings)      # noqa: E731
    some = r.random() < chance
    match v:
        case Sequence():
            return b"".join(map(again, v))
        case cbor2.CBORTag():
            return cbor2.dumps(cbor2.CBORTag(v.tag, 0))[:-1] + again(v.value)
        case list():
            items = b"".join(map(again, v))
            return b"\x9f" + items + b"\xff" if some else cbor2.dumps([0] * len(v))[:-len(v) or None] + items
        case dict():
            items = b"".join(again(k) + again(x) for k, x in v.items())
            return b"\xbf" + items + b"\xff" if some else cbor2.dumps(dict.fromkeys(range(len(v))))[:1 + (len(v) > 23)] + items
        case bytes() | str() if some and strings:
            parts, at = [], 0
            while at < len(v):
                n = r.choice([0, 1, 5, 24, 400])
                parts.append(cbor2.dumps(v[at:at + n]))
                at += n
            return (b"\x7f" if isinstance(v, str) else b"\x5f") + b"".join(parts) + b"\xff"
    return dumps(v)


class Schema:
    told_apart, sequences, groups, loops, open = 0, 0, 0, 0, 0

    def __init__(self, r):
        self.r, self.n, self.rules, self.options, self.pair = r, 0, [], [], None
        self.around, self.made, self.level = [], {}, 0         # structures that are not complete, values of the others
        self.lists = 0          # around what is made now: a structure has 64 KB at most
        self.root, opts = self.struct(0), ""
        if r.random() < .4:
            self.forget((0, 0))
            self.root, opts = self.value(self.name("z")) if r.random() < .7 else (self.sequence(0, True) or self.struct(0), "")
        self.cddl = "\n".join(reversed(self.rules)) + "\n"
        self.options.append(f"{self.root.text} root {opts}")
        if '"off"' in self.cddl:
            self.options.append(".feature without=off")

    def value(self, name):
        """Root of any type, and its options."""
        t = self.wrapped(1, f"{name}-value") if self.r.random() < .5 else self.type(1)
        self.rules.append(f"{name} = {t.text}")
        self.options += [f"{name}{k} {v}" for k, v in t.opts.items() if k]
        return Type(name, t.value, t.bad), t.opts.get("", "")

    def name(self, what):
        self.n += 1
        return f"{what}{self.n}"

    def between(self, low, high):
        r = self.r
        return lambda: r.choice([low, high, r.randint(low, high), min(max(r.randint(-300, 300), low), high)])

    # ---- Types ----

    def limits(self, base, low, high):
        """Range, or controls."""
        match self.r.randrange(8):
            case 0 | 1 | 2 | 3:
                return f"{low}..{high}"
            case 4:
                return f"({low}..{high}) .within {base}"
            case 5:
                return f"({base} .ge {low}) .and ({low - 1}..{high})"
        step = int(base in ("int", "uint"))
        left = self.r.choice([f"{base} .ge {low}", f"{base} .gt {low - 1}"] if step else [f"{base} .ge {low}"])
        right = self.r.choice([f".le {high}", f".lt {high + 1}"] if step else [f".le {high}"])
        if self.r.random() < .3:
            left, right = f"{base} {right}", left.partition(" ")[2]
        return f"({left}) {right}"

    def number(self):
        r = self.r
        match r.randrange(6):
            case 5:
                low, high = sorted(r.sample(range(0, 300), 2))
                return Type(f"{low}...{high}", self.between(low, high - 1), [low - 1, high, None], number=(low, high - 1), cbor=0)
            case 0:
                n = r.choice([1, 2, 4, 8])
                low, high, text = 0, 2**(8 * n) - 1, f"uint .size {n}"
            case 1:
                low, high = sorted(r.choice([0, 1, 255, 256, 65535, 65536, 2**32 - 1, r.randrange(2**32)]) for _ in "ab")
                text = self.limits("uint", low, high)
            case 2:
                low = r.choice([-1, -128, -129, -32768, -32769, -I32])
                high = r.choice([0, 127, 128, 32767, 32768, I32 - 1])
                text = self.limits("int", low, high)
            case 3:
                low, high, text = -I32, I32 - 1, "int"
            case 4:
                bits = r.choice([8, 16, 32])
                return Type("uint", self.between(0, 2**bits - 1), [2**bits, -1, "1", None], {"": f"type=u{bits}"}, (0, 2**bits - 1),
                            cbor=0)
        return self.other_than(Type(text, self.between(low, high), [low - 1, high + 1, "1", None, 1.5], number=(low, high), cbor=0 if low >= 0 else None))

    def other_than(self, t, v=None):
        """.ne"""
        if self.r.random() < .85 or v is None and t.number[0] >= t.number[1] - 1:
            return t
        v = t.value() if v is None else v
        text = json.dumps(v) if isinstance(v, str) else f"h'{v.hex()}'" if isinstance(v, bytes) else v
        return Type(f"({t.text}) .ne {text}", lambda: next(x for _ in iter(int, 1) if (x := t.value()) != v), [v, *t.bad], t.opts, cbor=t.cbor)

    def wide(self):
        r = self.r
        low, high = sorted(r.choice([-2**63, -2**40, -I32 - 1, -1, 0, 2**32, 2**40, 2**63 - 1, r.randrange(2**50)]) for _ in "ab")
        return Type(f"{low}..{high}", self.between(low, high), [low - 1, high + 1, "1", None], number=(low, high))

    def holes(self):
        r = self.r
        values = r.sample([r.choice([-70000, -200, -1]), 0, 2, 5, 200, r.choice([300, 70000])], r.randint(2, 5))
        return Type(" / ".join(map(str, values)), lambda: r.choice(values), [71000, 3, "0"], cbor=0 if min(values) >= 0 else None)

    def mask(self):
        """Bits of a number."""
        r = self.r
        bits = r.sample(range(r.choice([8, 16, 33, 64])), r.randint(1, 6))
        if r.random() < .2:
            bits = list(range(len(bits)))
        value = lambda: sum(1 << b for b in bits if r.random() < .5)       # noqa: E731
        text = "&(" + ", ".join(f"b{b}: {b}" for b in bits) + ")" if r.random() < .7 or len(bits) < 2 else "(" + " / ".join(map(str, bits)) + ")"
        if text[0] == "&" and r.random() < .5:
            name = self.name("m")
            self.rules.append(f"{name} = {text}")
            text = name
        bad = [value() | 1 << b for b in (next(b for b in range(65) if b not in bits), max(bits) + 1) if b < 64]
        return Type(f"uint .bits {text}", value, [*bad, -1, None], number=(0, 0) if max(bits) < 31 else None, cbor=0)

    def fixed(self):
        text, v, bad = self.r.choice([("5", 5, 6), ("-300", -300, 300), ('"a b"', "a b", "a c"), ("false", False, True), ("h'0102'", b"\1\2", b"\1"),
                                      ("null", None, False), ("1.5", F(1.5, 2), F(2.5, 2)), ("0.1", F(0.1, 8), 0), ("4294967296", 2**32, 0),
                                      ("bstr .size 0", b"", b"\0"), ("tstr .size 0", "", "a")])
        return Type(text, lambda: v, [bad, [v]])

    def wrapped(self, depth, path):
        """In a tag, or in a byte string."""
        t = self.type(depth + 1, path=path)
        if any(str(v).startswith("bits") for v in t.opts.values()) or t.text == "null" \
                or t.is_list and t.cbor == 6:            # not supported if the field is optional
            t = self.flag()
        if t.list_inside or t.is_list:
            first = t.value
            t = Type(t.text, lambda: next(v for _ in iter(int, 1) if (v := first())), t.bad, t.opts, list_inside=True)
        if self.r.random() < .6:
            n = self.r.choice([0, 1, 24, 55799, 2**32 - 2])
            tag = cbor2.CBORTag
            return Type(f"#6.{n}({t.text})", lambda: tag(n, t.value()), [tag(n + 1, t.value()), None, *(tag(n, b) for b in t.bad)], t.opts, cbor=6, list_inside=t.list_inside)
        return Type(f"bstr .cbor ({t.text})", lambda: dumps(t.value()), [b"", dumps(t.value()) + b"\0", None, *(dumps(b) for b in t.bad)],
                    t.opts, cbor=2, list_inside=t.list_inside)

    def real(self):
        r = self.r
        some = lambda low, high: r.choice([low, high, r.uniform(low, high)])         # noqa: E731
        match r.randrange(5):
            case 0:
                return Type("float16", lambda: F(some(-65504, 65504), 2), [1, "1", None, F(65520)], cbor=7.5)
            case 1:
                return Type("float32", lambda: F(some(-3e38, 3e38)), [1, "1", None, F(1e39, 8)], cbor=7.5)
            case 2:
                return Type("float64", lambda: F(some(-1e300, 1e300), 8), [1, "1", None], cbor=7.5)
            case 3:
                low, high = sorted(round(r.uniform(-1000, 1000), 1) for _ in "ab")
                size = r.choice([4, 8])
                return Type(self.limits("float", low, high + 1), lambda: F(some(low, high + 1), size), [0, F(low - 1), F(high + 2, 8)], {"": f"type=f{8 * size}"}, cbor=7.5)
            case 4:
                size = r.choice([4, 8])
                return Type(r.choice(["float", "number"]), lambda: F(some(-1e30, 1e30), size), ["1", None], {"": f"type=f{8 * size}"})

    def typed(self):
        r, (tag, size) = self.r, self.r.choice([(64, 1), (68, 1), (69, 2), (70, 4), (71, 8), (72, 1), (77, 2), (78, 4), (79, 8), (85, 4), (86, 8)])
        low, most = r.choice([0, 0, 1, 2]), r.choice([2, 3, 5] if self.lists else [2, 3, 5, 255, 256, 260])
        make = lambda n: cbor2.CBORTag(tag, r.randbytes(n * size))       # noqa: E731
        text = f"#6.{tag}(bstr)"
        if low or r.random() < .3:
            text = f"#6.{tag}(bstr .size ({max(low * size - r.randrange(size), 0)}..{4 * size + r.randrange(size)}))"
            most = min(most, 4)
        bad = [make(most + 1), cbor2.CBORTag(tag + 1, b""), b"", None, *([make(low - 1)] if low else []), *([cbor2.CBORTag(tag, bytes(low * size + 1))] if size > 1 else [])]
        return Type(text, lambda: make(r.choice([low, most, r.randint(low, min(most, 4))])), bad, {"": f"max={most}"}, is_list=True, cbor=6)

    def flag(self):
        if self.r.random() < .4:
            return Type("true", lambda: True, [False, 1, None], number="true", cbor=7)
        return Type("bool", lambda: self.r.random() < .5, [0, None], number="bool", cbor=7)

    def string(self):
        r, text = self.r, self.r.random() < .5
        low, high = sorted((r.randint(0, 6), r.randint(1, 30)))
        if r.random() < .3:
            low = high
        make = (lambda n: "x" * n) if text else (lambda n: bytes(n))
        bad = [make(high + 1), *([make(low - 1)] if low else []), b"x" if text else "x", 1]
        opts = {"": "inline"} if not text and low == high and r.random() < .7 else {}
        size = low if low == high else f"({low}..{high})"
        size = f"{'tstr' if text else 'bstr'} .size {size}"
        if text and r.random() < .2:
            size = f'({size}) .regexp "x*"'
        return self.other_than(Type(size, lambda: make(r.randint(low, high)), bad, opts, cbor=3 if text else 2), "q" * high if text else b"q" * high)

    def enum(self):
        name, n = self.name("e"), self.r.randint(2, 5)
        self.rules.append(f"{name} = " + " / ".join(f"{name}-{i}" for i in range(n)) + "".join(f"\n{name}-{i} = {i}" for i in range(n)))
        return Type(name, lambda: self.r.randrange(n), [n, -1, None], cbor=0)

    def items(self, depth):
        """Value of a list."""
        self.lists += 1
        t = self.type(depth + 1, named=False)
        self.lists -= 1
        opts = {f".value{k}": v for k, v in t.opts.items()}
        if t.cbor is not None and not t.is_list and self.r.random() < .3:
            return Type(f"{t.text} / null", lambda: None if self.r.random() < .3 else t.value(), [b for b in t.bad if b is not None], opts)
        return Type(t.text, t.value, t.bad, opts)

    def list(self, depth):
        r, t = self.r, self.items(depth)
        low, most = r.randint(0, 2), r.randint(2, 5)
        count = f"{low}*{most if r.random() < .5 else ''}"
        value = lambda n: [t.value() for _ in range(n)]     # noqa: E731
        bad = [value(most + 1), {}, *([value(low - 1)] if low else []), *([b] + value(max(low - 1, 0)) for b in t.bad)]
        return Type(f"[{count} {t.text}]", lambda: value(r.randint(low, most)), bad, t.opts | {"": f"max={most}"}, is_list=True, cbor=4)

    def bits(self):
        r, size = self.r, self.r.choice([8, 16, 32, 64])
        low, high = sorted(r.sample(range(size), 2))
        most, text = high, f"{low}..{high}"
        if r.random() < .3:
            low, most, text = 0, size - 1, r.choice(["uint", "uint .size 1"])
        least = r.randint(0, 1)
        value = lambda: sorted(r.sample(range(low, most + 1), r.randint(least, most - low + 1)))       # noqa: E731
        return Type(f"[{least}* {text}]", value, [{}, [most + 1], ["1"], [None], *([[]] if least else []), *([[low - 1]] if low else [])],
                    {"": f"bits=u{size}"}, is_list=True, cbor=4)

    def generic(self):
        """2 items of the same type."""
        r, t = self.r, self.r.choice([self.number, self.flag, self.string])()
        while t.opts:
            t = self.flag()
        if not self.pair:
            self.pair = self.name("p")
            self.rules.append(f"{self.pair}<t> = [x: t, ? y: t]" if r.random() < .5 else f"{self.pair}<a> = [a, ? y: a]")
        # absent is the only way to say false
        return Type(f"{self.pair}<{t.text}>", lambda: [t.value() for _ in range(r.randint(1, 2))], [[], [None], *([b] for b in t.bad)], cbor=4)

    def pairs(self, depth):
        r, t = self.r, self.items(depth)
        first, low, most = r.choice([-3, 0, 1, 250]), r.randint(0, 1), r.randint(2, 4)
        if r.random() < .3:
            texts = lambda n: {k: t.value() for k in r.sample(["", "a", "bc", "\u00e9", "x" * 24], n)}        # noqa: E731
            bad = [texts(most + 1), [], {"x" * 25: t.value()}, {1: t.value()}, *({"a": b} for b in t.bad)]
            return Type(f"{{ {low}* tstr .size (0..24) => {t.text} }}", lambda: texts(r.randint(low, most)), bad,
                        t.opts | {"": f"max={most}"}, is_list=True, cbor=5)
        if r.random() < .3:
            both = lambda n: {k: t.value() for k in r.sample([*range(first, first + 6), "", "a", "x" * 24], n)}        # noqa: E731
            keys = r.choice([f"{first}..{first + 5} / tstr .size (0..24)", f"tstr .size (0..24) / {first}..{first + 5}"])
            if r.random() < .5:
                name = self.name("k")
                self.rules.append(f"{name} = {keys}")
                keys = name
            else:
                keys = f"({keys})"
            bad = [both(most + 1), [], {"x" * 25: t.value()}, {first + 6: t.value()}, {b"a": t.value()}, *({"a": b} for b in t.bad)]
            return Type(f"{{ {low}* {keys} => {t.text} }}", lambda: both(r.randint(low, most)), bad, t.opts | {"": f"max={most}"}, is_list=True, cbor=5)
        value = lambda n: {k: t.value() for k in r.sample(range(first, first + 6), n)}      # noqa: E731
        bad = [value(most + 1), [], {first + 6: t.value()}, *({first: b} for b in t.bad)]
        return Type(f"{{ {low}* {first}..{first + 5} => {t.text} }}", lambda: value(r.randint(low, most)), bad,
                    t.opts | {"": f"max={most}"}, is_list=True, cbor=5)

    def decimal(self):
        (name, tag), some = self.r.choice([("decfrac", 4), ("bigfloat", 5)]), self.between(-2**63, 2**63 - 1)
        value = lambda e, m, n=tag: cbor2.CBORTag(n, [e, m])          # noqa: E731
        return Type(name, lambda: value(self.between(-I32, I32 - 1)(), some()), [value(0, 0, tag ^ 1), value(0, 2**63), value(I32, 0), value(0, None), 1, None], cbor=6)

    def forget(self, at):
        """Rules that are not used."""
        del self.rules[at[0]:], self.options[at[1]:]
        if not any(x.startswith(f"{self.pair}<") for x in self.rules):
            self.pair = None

    def choice(self, depth):
        name, types, start = self.name("c"), {}, (len(self.rules), len(self.options))
        for _ in range(4):
            before = len(self.rules), len(self.options)
            t = self.type(depth + 1, named=False)
            if t.cbor is not None and not t.is_list and t.cbor not in types:
                types[t.cbor] = t
            else:
                self.forget(before)
        if len(types) < 2:
            self.forget(start)
            return self.number()
        names = [f"{name}-v{i}" for i in range(len(types))]
        self.rules.append(f"{name} = " + " / ".join(names) + "".join(f"\n{n} = {t.text}" for n, t in zip(names, types.values())))
        for n, t in zip(names, types.values()):
            self.options += [f"{name}.{n}{k} {v}" for k, v in t.opts.items()]
        return Type(name, lambda: self.r.choice(list(types.values())).value(), [None, cbor2.undefined])

    def first(self, depth):
        """Alternatives with a fixed value, written in several ways."""
        r, name, is_map, count = self.r, self.name("x"), self.r.random() < .6, self.r.randint(2, 4)
        marks = r.sample([("0", 0), ("1", 1), ("300", 300), ("-1", -1), ('"a"', "a"), ('"b"', "b"), ("false", False), ("h'01'", b"\1")], count)
        style = r.randrange(5 if is_map else 2)        # names, //, with a common field, the same with a group, with a group inside another one
        common, alts, texts = None, [], []
        if style >= 2:
            common = self.number()
            self.options += [f"{name}.c{k} {v}" for k, v in common.opts.items()]
        for i, (text, v) in enumerate(marks):
            fields, lines = [("t" if is_map else 0, Type(text, lambda v=v: v, ["zz"]), False, None)], [f"t: {text}"]
            for j in range(r.randint(0, 3)):
                t, optional = self.type(depth + 1, path=f"{name}-v{i}-f{j}"), r.random() < .3 and (is_map or j == 2)
                if t.is_list and (is_map or t.cbor is None):
                    optional = False
                lines.append(f"{'? ' if optional else ''}f{j}: {t.text}")
                self.options += [f"{name}-v{i}.f{j}{k} {v}" for k, v in t.opts.items()]
                fields.append((f"f{j}" if is_map else j + 1, t, optional, False if t.number == "true" else None))
            alts.append(([("c", common, False, None)] if common else []) + fields)
            texts.append(",\n  ".join(lines))
        left, right = "{}" if is_map else "[]"
        if style == 0:
            self.rules += [f"{name}-v{i} = {left}\n  {t}\n{right}" for i, t in enumerate(texts)]
            self.rules.append(f"{name} = " + " / ".join(f"{name}-v{i}" for i in range(count)))
        elif style == 1:
            self.rules.append(f"{name} = {left}\n  " + "\n  //\n  ".join(texts) + f"\n{right}")
        else:
            group = "(" + "\n  //\n  ".join(texts) + ")"
            if style >= 3:
                self.rules.append(f"{name}-g = {group}")
                group = f"{name}-g"
            if style == 4:
                self.rules.append(f"{name}-h = (\n  c: {common.text},\n  {group}\n)")
            self.rules.append(f"{name} = {{\n  {f'{name}-h' if style == 4 else f'c: {common.text}, {group}'}\n}}")
        bad = [None, {}, [], "zz"] + [b for a in alts for b in self.struct_bad(is_map, a)]
        return Type(name, lambda: self.struct_value(is_map, r.choice(alts))[0], bad)

    def either(self, depth):
        """Any 2 types, if ucddl.py can tell them apart."""
        name, start = self.name("y"), (len(self.rules), len(self.options))
        make = self.r.choice([[self.number, self.holes, self.wide], [self.real, self.number], [self.string], [lambda: self.struct(depth + 1)], [lambda: self.list(depth)],
                              [lambda: self.type(depth + 1, named=False)]])
        types = [self.r.choice(make)() for _ in "ab"]
        self.rules.append(f"{name} = {name}-v0 / {name}-v1" + "".join(f"\n{name}-v{i} = {t.text}" for i, t in enumerate(types)))
        for i, t in enumerate(types):
            self.options += [f"{name}.{name}-v{i}{k} {v}" for k, v in t.opts.items() if "default" not in v]
        try:
            ucddl.Compiler("\n".join(reversed(self.rules)), "\n".join([*self.options[start[1]:], f"{name} root"]), "x").generate("x")
        except SystemExit as e:
            assert "also accepts" in str(e) or "not supported" in str(e) or "not a message" in str(e), e
            self.forget(start)
            return self.number()
        Schema.told_apart += 1
        return Type(name, lambda: self.r.choice(types).value(), [cbor2.undefined])

    def select(self, depth):
        """2 items of an array."""
        name, types = self.name("g"), {}
        for number in self.r.sample([0, 1, 2, 23, 24, 254], self.r.randint(2, 4)):
            types[number] = self.struct(depth + 1) if self.r.random() < .6 else Type("null", lambda: None)
        self.rules.append(f"{name} = (\n  " + " //\n  ".join(f"({n}, {t.text})" for n, t in types.items()) + "\n)")
        return name, types

    def row(self, depth):
        """Array with repeated items at the end."""
        r, name, count = self.r, self.name("r"), self.r.randint(1, 4)
        types, last = [self.type(depth + 1) for _ in range(count)], self.items(depth)
        for i, t in enumerate(types):
            self.options += [f"{name}.f{i}{k} {v}" for k, v in t.opts.items()]
        group, choice = self.select(depth + 1) if depth < 3 and r.random() < .5 else (None, None)
        low, most = r.randint(0, 2), r.randint(2, 6)
        named = r.random() < .5
        place = f"{name}.{'end' if named else last.text if re.fullmatch(USER, last.text) else f'v{count + bool(group)}'}"
        self.options += [f"{place} max={most}", *(f"{place}{k} {v}" for k, v in last.opts.items())]
        self.rules.append(f"{name} = [\n" + "".join(f"  f{i}: {t.text},\n" for i, t in enumerate(types)) + (f"  {group},\n" if group else "") +
                          f"  {low}* {'end: ' if named else ''}{last.text}\n]")

        def value(n):
            number = r.choice(list(choice)) if group else None
            return [t.value() for t in types] + ([number, choice[number].value()] if group else []) + [last.value() for _ in range(n)]

        bad = [{}, value(most + 1), [], *([value(low - 1)] if low else [])]
        for i, t in enumerate(types):
            bad += [v[:i] + [b] + v[i + 1:] for b in t.bad if (v := value(low))]
        bad += [value(max(low - 1, 0)) + [b] for b in last.bad]
        return Type(name, lambda: value(r.randint(low, most)), bad, cbor=4)

    def sequence(self, depth, root=False):
        """Array with optional items, repeated items and groups anywhere, if ucddl.py can tell them apart."""
        r, start = self.r, (len(self.rules), len(self.options))
        for _ in range(8):
            name, parts, lines = self.name("q"), [], []
            for i in range(r.randint(1, 4)):
                parts.append(self.part(depth, name, sum(p.width for _, p in parts), lines))
            alone = not root and len(parts) == 1 and re.match(r"\d\*", lines[0])
            inside = alone and (m := re.fullmatch(r"\d\* (h\d+)", lines[0]))
            if inside:          # [* g] is a list
                lines = [f"f0: [{lines[0]}]"]
                self.options = [x.replace(f"{name}.{m[1]} max", f"{name}.f0 max") for x in self.options]
            elif alone:
                self.forget(start)
                continue
            left, right = "()" if root else "[]"
            self.rules.append(f"{name} = {left}\n  " + ",\n  ".join(lines) + f"\n{right}")
            try:
                c = ucddl.Compiler("\n".join(reversed(self.rules)), "\n".join([*self.options[start[1]:], f"{name} root"]), "x")
                c.generate("x")
                if inside or c.parsed[name][0] in ("SEQ", "GROUP"):
                    break
                self.forget(start)          # as row() and struct()
            except SystemExit as e:
                assert re.search("also accepts|cannot be empty", str(e)), e
                self.forget(start)
        else:
            return None
        Schema.sequences += 1
        make = Sequence if root else list
        value = lambda: make(sum((p() for p, _ in parts), []))      # noqa: E731
        bad = [{}, None]
        if any(p.need for _, p in parts):
            bad.append(make([]))
        for _ in range(6):
            v = value()
            if not any(p.hole for _, p in parts) and v:
                at = r.randrange(len(v))
                bad.append(make(v[:at] + [cbor2.undefined] + v[at + 1:]))
            bad.append(make(v + [cbor2.undefined]))
            if len(parts) == 1 and (whole := parts[0][1].whole) and v:         # only required items, in a repeated group
                bad.append(make(v[:-1]))
                at = r.randrange(len(v))
                bad += [make(v[:at] + [b] + v[at + 1:]) for b in whole[at % len(whole)].bad[:2]]
        if root:
            return Type(name, lambda: next(v for _ in iter(int, 1) if (v := value())), bad[2:])      # nothing: as an error in main.c
        if inside:
            return Type(name, lambda: [value()], [[b] for b in bad] + [[], None], cbor=4)
        return Type(name, value, bad, cbor=4)

    def part(self, depth, name, i, lines):
        """Adds a line. Returns (function that gives the items, Part)."""
        r = self.r

        def typed(where, optional):
            t = self.type(depth + 2, named=r.random() < .5)
            self.options.extend(f"{where}{k} {v}" for k, v in t.opts.items())
            if not optional:
                return t, lambda: [t.value()]
            return t, lambda: [] if r.random() < .4 or (t.is_list or t.list_inside) and not content(v := t.value()) or t.number == "true" and not t.value() else [v if t.is_list or t.list_inside else t.value()]

        def group(prefix, optional_last):
            count = r.randint(2, 3)
            types = [typed(f"{prefix}.g{i}{j}", optional_last and j == count - 1) for j in range(count)]
            text = ", ".join(f"{'? ' if optional_last and j == count - 1 else ''}g{i}{j}: {t.text}" for j, (t, _) in enumerate(types))
            return [t for t, _ in types], text, lambda: sum((v() for _, v in types), [])

        match r.randrange(8):
            case 0 | 1:
                t, value = typed(f"{name}.f{i}", False)
                lines.append(f"f{i}: {t.text}")
                return value, Part(True)
            case 2 | 3:
                t, value = typed(f"{name}.f{i}", True)
                lines.append(f"? f{i}: {t.text}")
                return value, Part(False)
            case 4:                             # several items of the same type
                t, (low, most) = self.items(depth + 2), (r.randint(0, 2), r.randint(2, 4))
                self.options += [f"{name}.f{i} max={most}", *(f"{name}.f{i}{k} {v}" for k, v in t.opts.items())]
                lines.append(f"{low}* f{i}: {t.text}")
                return lambda: [t.value() for _ in range(r.randint(low, most))], Part(low > 0)
            case 5:                             # optional group
                types, text, value = group(name, False)
                lines.append(f"? ({text})")
                return lambda: value() if r.random() < .6 else [], Part(False, width=len(types))
            case 6:                             # repeated group, with a name or not
                least, most, last, g = r.randint(0, 2), r.randint(2, 4), r.random() < .4, self.name("$h" if r.random() < .5 else "h")
                types, text, value = group(g if g[0] == "h" else f"{name}", last)
                if g[0] == "h":
                    self.rules.append(f"{g} = ({text})")
                    lines.append(f"{least}* {g}")
                    self.options.append(f"{name}.{g} max={most}")
                else:
                    lines.append(f"{least}* ({text})")
                    self.options.append(f"{name}.v{i} max={most}")
                return lambda: sum((value() for _ in range(r.randint(least, most))), []), Part(least > 0, whole=types if not last else None)
        # Choice of groups, repeated or not
        marks, again, alts, texts = r.sample([0, 1, 5, 300, -1, "a"], r.randint(2, 3)), r.random() < .7, [], []
        g = self.name("h")
        for k, mark in enumerate(marks):
            types = [self.r.choice([self.number, self.string, self.flag, lambda: self.struct(depth + 2)])() for _ in range(r.choice([1, 1, 1, 2]))]
            types = [t if not t.opts else self.holes() for t in types]
            alts.append((mark, types))
            texts.append(", ".join([f'"{mark}"' if mark == "a" else str(mark), *(f"g{i}{k}{j}: {t.text}" for j, t in enumerate(types))]))
        # Wrong content: UCDDL_UNKNOWN
        select = all(len(types) == 1 and m != "a" and 0 <= m < 255 for m, types in alts)
        if r.random() < .5:
            self.rules.append(f"{g} = ({texts[0]})" + "".join(f"\n{g} //= ({x})" for x in texts[1:]))
            texts, place = [g], g
        else:
            place = f"v{i}"
        if select:
            for m, types in alts:
                self.options.append(f"{g if texts == [g] else name + ('-' + place + '-entry' if again else '-choice')}.{m} name=w{m}")
        low, most = r.randint(0, 1), r.randint(2, 4)
        lines.append(f"{f'{low}* ' if again else ''}" + (g if texts == [g] else "(" + " // ".join(texts) + ")"))
        if again:
            self.options.append(f"{name}.{place} max={most}")

        def one():
            mark, types = r.choice(alts)
            return [mark, *(t.value() for t in types)]
        if again:
            return lambda: sum((one() for _ in range(r.randint(low, most))), []), Part(low > 0, hole=select)
        return one, Part(True, hole=select)

    def others(self, name, lines):
        """Entries of a map that have no field: 1 or 2 lists, and their values."""
        r, some = self.r, []
        for where, key, keys in r.sample([("tstr", "tstr .size (40..41)", ["y" * 40, "z" * 40, "y" * 41]), ("v", "1000..1005 / h'09'", [1000, 1003, 1005, b"\x09"]),
                                          ("v", "-1009..-1003", [-1003, -1005, -1009])], r.randint(1, 2)):
            t, low, most = self.items(3), r.choice([0, 0, 1]), r.randint(1, 3)
            where = f"{name}.o{len(some)}"
            rule = self.name("k")
            self.rules.append(f"{rule} = {key}")
            lines.append(f"  {'+' if low else '*'} {rule} => {t.text}")
            self.options += [f"{name}.{rule} max={most} name=o{rule}", *(f"{name}.{rule}{k} {v}" for k, v in t.opts.items())]
            some.append((keys, t, low, most))
        if r.random() < .5:
            lines.append("  * any => any")
        value = lambda n=None: {k: t.value() for keys, t, low, most in some for k in r.sample(keys, r.randint(low, most) if n is None else n(low, most))}       # noqa: E731
        bad = [{keys[0]: b} for keys, t, _, _ in some for b in t.bad[:3]]
        bad += [{k: t.value() for k in keys} for keys, t, _, most in some if most < len(keys)]
        Schema.open += 1
        return value, bad, any(low for _, _, low, _ in some)

    def loop(self):
        """A structure around this one, for an optional field."""
        r, name = self.r, self.r.choice(self.around)
        Schema.loops += 1

        def one():
            if self.level > 1 or name not in self.made:
                return ABSENT
            self.level += 1
            v = self.made[name]()
            self.level -= 1
            return v
        some = lambda n: [v for _ in range(n) if (v := one()) is not ABSENT]       # noqa: E731
        match r.randrange(5):
            case 0 | 1:
                return Type(name, one, [None, 1, "x"])
            case 2:
                return Type(f"[* {name}]", lambda: some(r.randint(0, 2)), [{}, None, [1], [None]], {"": "max=2"}, is_list=True, cbor=4)
            case 3:
                return Type(f"{{ * 0..9 => {name} }}", lambda: dict(zip(range(9), some(r.randint(0, 2)))), [[], {1: None}, {10: {}}], {"": "max=2"}, is_list=True, cbor=5)
        inside = lambda f: lambda: ABSENT if (v := one()) is ABSENT else f(v)           # noqa: E731
        if r.random() < .5:
            return Type(f"#6.70({name})", inside(lambda v: cbor2.CBORTag(70, v)), [None, cbor2.CBORTag(70, 1)])
        return Type(f"bstr .cbor {name}", inside(dumps), [None, b"", b"\x01"])

    def alone(self, make):
        """Compiled before the structures around it are complete."""
        around, self.around = self.around, []
        result = make()
        self.around = around
        return result

    def struct(self, depth, path=None):
        """path: name of the rule and of the field, for an inline structure."""
        inline = path and self.r.random() < .4
        name = path if inline else self.name("s")
        if inline:
            return self.struct_named(depth, name, inline)
        self.around.append(name)
        t = self.struct_named(depth, name, inline)
        self.around.pop()
        self.made[name] = t.value
        return t

    def struct_named(self, depth, name, inline):
        r, is_map = self.r, self.r.random() < .6
        both = False            # has a field that can be absent or null
        ends = False            # has a field that is not recursive
        count, fields, lines, consts, optional = r.randint(1, 8 if depth else 12), [], [], [], False
        keys = sorted(r.sample([*range(30), 200, 255], count))
        if is_map and r.random() < .4:
            keys = r.sample([*range(3), 24, 255, 256, 65536, 2**32, 2**64 - 1, -1, -2, -25, -300, -2**40, "", "a", "b", "a b", "\u00e9", "x" * 30], count)
        at = r.randrange(count) if not is_map and r.random() < .5 and depth < 3 else None
        for i, key in enumerate(keys):
            if i == at and not optional:
                group, types = self.select(depth)
                lines.append(f"  {group}")
                fields.append((None, types, False, None))
                continue
            f = f"{name}-f{i}" if is_map else f"f{i}"
            label = None
            if isinstance(key, str) and r.random() < .6:        # in the map, not a constant
                f = key = f"w{i}" if r.random() < .5 else f"w{i}-a"
                label = r.choice([f"{f}: ", f'"{f}": ', f'"{f}" => '])
            path = f"{name}-{f}"
            null = False
            loop = self.around and (is_map or i == count - 1) and r.random() < .1
            t = self.loop() if loop else self.type(depth + 1, path=path)
            ends = ends or not loop
            if not is_map and not loop and r.random() < .3 and not re.fullmatch(USER, t.text) and t.text[0] not in "[{" \
                    and not any(o.startswith(path) for o in self.options):      # inline structure
                f = f"v{i}"
            optional = r.random() < .5 or (optional and not is_map) or bool(loop)
            opts, default, text = dict(t.opts), None, t.text
            if optional and t.number and (t.number == "true" or r.random() < .5):
                if t.number not in ("bool", "true") and t.number[0] < I32 and t.number[1] >= -I32:
                    default = max(min(t.value(), I32 - 1), -I32)
                    opts[""] = f"{opts.get('', '')} default={default}"
                elif t.number == "bool":
                    default = r.random() < .5
                    opts[""] = f"default={str(default).lower()}"
            elif (not optional or is_map and r.random() < .5) and not loop and t.cbor is not None and not t.is_list and not t.list_inside and r.random() < .2:
                null = True
                text, t = f"{text} / null", Type(text, lambda t=t: None if r.random() < .3 else t.value(), [b for b in t.bad if b is not None])
            unnamed = f[0] == "v" and " / " not in text
            lines.append(f"  {'? ' if optional else ''}" + ("" if unnamed else label or f"{f}{' =>' if is_map else ':'} ") + text)
            if f != key:
                consts.append(f"{f} = " + (f'"{key}"' if isinstance(key, str) else str(key)))
            self.options += [f"{name}.{f}{k} {v}" for k, v in opts.items()]
            fields.append((key, t, optional, default))
            both = both or optional and null
        # * (a // b): optional fields of a map. At least one, if there is nothing else
        if is_map and (both or r.random() < .2):
            more, wrong, need = self.others(name, lines) if not both or r.random() < .3 else (dict, [], False)
            text = "{\n" + ",\n".join(lines) + "\n}"
            self.rules.append("\n".join(consts))
            if not inline:
                self.rules.append(f"{name} = {text}")
            bad = [b | more() for b in self.struct_bad(is_map, fields) if isinstance(b, dict)] + [[]]
            bad += [self.struct_value(is_map, fields)[0] | more() | b for b in wrong] + ([self.struct_value(is_map, fields)[0]] if need else [])
            return Type(text if inline else name, lambda: self.struct_value(is_map, fields)[0] | more(), bad, cbor=5)
        runs, some = [(i, k) for i in range(count) for k in range(i + 1, count + 1) if is_map and all(f[2] for f in fields[i:k])], False
        if runs and (r.random() < .3 or (0, count) in runs):
            i, k = r.choice(runs) if (0, count) not in runs else (0, count)
            some = k - i == count and ends and r.random() < .7
            alone = [x.replace("? ", "", 1) for x in lines[i:k]]
            if some and r.random() < .5:
                if not any(x.startswith("ne<") for x in self.rules):
                    self.rules.append("ne<t> = (t) .and ({ + any => any })")
            elif r.random() < .5:
                group = self.name("$$h")
                self.rules += [f"{group} //= (\n{x}\n)" for x in reversed(alone)]       # self.cddl has the last rule first
                lines[i:k] = [f"  {'+' if some else '*'} {group}"]
            else:
                lines[i:k] = [f"  {'+' if some else '*'} (" + " //\n".join(alone) + ")"]
            some = some and ("ne<" if len(lines) == count and lines[0].startswith("  ?") else "+")
            return self.struct_end(name, inline, is_map, fields, lines, consts, some)
        # Optional group of a map with optional fields, or another group inside
        runs = [(i, k) for i in range(count) for k in range(i + 2, count + 1) if is_map and any(not f[2] for f in fields[i:k])
                and not any(f[2] and (f[3] is not None or f[1].is_list and f[1].cbor == 6) for f in fields[i:k])]
        if runs and r.random() < .35:
            return self.struct_groups(name, inline, fields, lines, consts, r.choice(runs))
        # Optional group: for an array, at the end
        maybe = None
        runs = [(i, k) for i in range(count) for k in range(i + 2, count + 1)
                if (not any(f[2] or f[0] is None for f in fields[i:k]) if is_map else k == count and not fields[i][2] and fields[i][0] is not None
                    and not (fields[i + 1][2] and (" / null" in lines[i] or fields[i][1].is_list or fields[i][1].list_inside)))]     # as ? x
        if runs and r.random() < .35:
            maybe = i, k = r.choice(runs)
            if r.random() < .5:
                group = self.name("h")
                self.rules.append(f"{group} = (\n" + ",\n".join(lines[i:k]) + "\n)")
                lines[i:k] = [f"  ? {group}"]
            else:
                lines[i:k] = ["  ? (" + ",".join(lines[i:k]) + ")"]
        elif r.random() < .3:
            # A group for some of the entries
            group, (i, k) = self.name("h"), sorted((r.randrange(count), r.randint(1, count)))
            if k - i > 1 or k > i and re.match(r"\s*(\? )?[\w-]+(:| =>)", lines[i]):       # (uint) is a type
                self.rules.append(f"{group} = (\n" + ",\n".join(lines[i:k]) + "\n)")
                lines[i:k] = [f"  {group}"] if r.random() < .7 else ["  (" + ",".join(lines[i:k]) + ")"]
        if r.random() < .2:
            lines.append(r.choice(["  * int => any", "  $$more", "  * (int / tstr) => any", "  * tstr => bstr"]) if is_map else "  * any")
            if "bstr" in lines[-1]:
                self.options.append(f"{name}.tstr skip")
        text = f"{'{['[not is_map]}\n" + ",\n".join(lines) + f"\n{'}]'[not is_map]}"
        if is_map:
            self.rules.append("\n".join(consts))
        if not inline:
            self.rules.append(f"{name} = {text}")
        bad = self.struct_bad(is_map, fields)
        if not maybe:
            return Type(text if inline else name, lambda: self.struct_value(is_map, fields)[0], bad, cbor=5 if is_map else 4)
        i, k = maybe
        if not is_map and i == 0:
            bad = [b for b in bad if b != []]
        if not is_map and not fields[i + 1][2]:
            bad.append(self.struct_value(is_map, fields)[0][:i + 1 + sum(f[0] is None for f in fields[:i])])
        return Type(text if inline else name, lambda: self.struct_value(is_map, fields if r.random() < .6 else fields[:i] + fields[k:])[0], bad,
                    cbor=5 if is_map else 4)

    def struct_groups(self, name, inline, fields, lines, consts, outer):
        r, (i, k) = self.r, outer
        groups = [outer]
        if k - i > 2 and r.random() < .6:
            a = r.randrange(i, k - 1)
            b = r.randint(a + 2, k)
            if any(not f[2] for f in (*fields[i:a], *fields[b:k])):
                groups.append((a, b))
        before = len(lines)
        for a, b in reversed(groups):
            b -= before - len(lines)
            group = ",\n".join(lines[a:b])
            if r.random() < .5:
                h = self.name("h")
                self.rules.append(f"{h} = (\n{group}\n)")
                lines[a:b] = [f"  ? {h}"]
            else:
                lines[a:b] = [f"  ? ({group})"]
        self.rules.append("\n".join(consts))
        text = "{\n" + ",\n".join(lines) + "\n}"
        if not inline:
            self.rules.append(f"{name} = {text}")

        def valid(v):
            """With the required fields of each group that has something."""
            for a, b in groups:
                inner = groups[1] if (a, b) == outer and len(groups) > 1 else (b, b)
                need = [f[0] for f in (*fields[a:inner[0]], *fields[inner[1]:b]) if not f[2]]
                if any(f[0] in v for f in fields[a:b]) and not all(x in v for x in need):
                    return False
            return all(f[0] in v for f in (*fields[:i], *fields[k:]) if not f[2])

        def value():
            v = self.struct_value(True, fields)[0]
            for a, b in groups:
                if r.random() < .4:
                    for f in fields[a:b]:
                        v.pop(f[0], None)
            return v

        Schema.groups += 1
        return Type(text if inline else name, value, self.struct_bad(True, fields, valid), cbor=5)

    def struct_end(self, name, inline, is_map, fields, lines, consts, some):
        text = "{\n" + ",\n".join(lines) + "\n}"
        if some == "ne<":
            text = f"ne<{text}>"
        elif not some:
            text = text[:-2] + ',\n  ? off: uint .feature "off"\n}'
        self.rules.append("\n".join(consts))
        if not inline:
            self.rules.append(f"{name} = {text}")
        bad = self.struct_bad(is_map, fields) + ([{}] if some else [])
        value = lambda: next(v for _ in iter(int, 1) if (v := self.struct_value(is_map, fields)[0]) or not some)        # noqa: E731
        return Type(text if inline else name, value, bad, cbor=5)

    def type(self, depth, named=True, path=None):
        r = self.r
        make = [self.number, self.number, self.flag, self.string, self.enum, self.bits, self.generic, self.wide, self.holes, self.real, self.typed, self.mask, self.decimal]
        if path:
            make.append(self.fixed)
            if depth < 6:
                make.append(lambda: self.wrapped(depth, path))
        if depth < 4:
            make += [lambda: self.struct(depth, path), lambda: self.row(depth), lambda: self.list(depth), lambda: self.pairs(depth)]
            if depth < 2:
                make.append(lambda: self.alone(lambda: self.sequence(depth)) or self.number())
            if named:
                make += [lambda: self.choice(depth), lambda: self.first(depth), lambda: self.alone(lambda: self.either(depth))]
        return r.choice(make)()

    # ---- Values ----

    def struct_value(self, is_map, fields):
        """Value, and index in it of each field."""
        r, values = self.r, []
        for key, t, optional, default in fields:
            if key is None:
                number = r.choice(list(t))
                values.append((number, t[number].value()))
                continue
            v = t.value()
            if optional and (r.random() < .4 or (v == default and default is not None) or (t.is_list and not content(v))):
                v = ABSENT
            values.append(v)
        if is_map:
            return {f[0]: v for f, v in zip(fields, values) if v is not ABSENT}, {i: f[0] for i, f in enumerate(fields)}
        while values and values[-1] is ABSENT:
            values.pop()
        result, at = [], {}
        for i, (v, (key, t, optional, default)) in enumerate(zip(values, fields)):
            if v is ABSENT:         # before another one
                if default is not None:
                    v = default
                elif t.is_list and (empty := [x for _ in range(40) if not content(x := t.value())]):
                    v = empty[0]
                else:
                    break
            at[i] = len(result)
            result += v if key is None else [v]
        # The last one written cannot be a default value
        while at and fields[i := max(at)][2] and (result[at[i]] == fields[i][3] and fields[i][3] is not None or
                                                  fields[i][1].is_list and not content(result[at[i]])):
            result.pop()
            del at[i]
        return result, at

    def struct_bad(self, is_map, fields, valid=lambda v: False):
        result = [1, [] if is_map else {}]
        for i, (key, t, optional, _) in enumerate(fields):
            for bad in ([] if key is None else t.bad):
                v, at = self.struct_value(is_map, fields)
                if is_map or i in at:
                    v[at[i]] = bad
                    result.append(v)
            if is_map and not optional:
                v, _ = self.struct_value(is_map, fields)
                del v[key]
                if not valid(v):
                    result.append(v)
        if not all(f[2] for f in fields) and not is_map:
            result.append([])
        return self.r.sample(result[2:], min(len(result) - 2, 12)) + result[:1]


# ---- C ----

MAIN = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
%s

union all { %s };

static const struct ucddl_msg *const msgs[] = { %s };

static bool indef;

static size_t again(const struct ucddl_msg *m, const uint8_t *in, size_t len, uint8_t *buf, size_t size)
{
	struct ucbor_dec d;
	struct ucbor_enc e;
	union all *a = malloc(m->size);		// exact size, for ASan
	size_t mem_size = getenv("MEM") ? atoi(getenv("MEM")) : 1 << 16;
	size_t offset   = getenv("OFFSET") ? atoi(getenv("OFFSET")) : 0;
	char  *mem      = malloc(offset + mem_size);

	memset(a, 0x55, m->size);
	if (indef)
		ucbor_dec_init_indef(&d, in, len);
	else
		ucbor_dec_init(&d, in, len);
	ucbor_dec_mem(&d, mem + offset, mem_size, getenv("DEPTH") ? atoi(getenv("DEPTH")) : 8);
	ucbor_enc_init(&e, buf, size);
	if (ucddl_dec(&d, m, a) && ucbor_dec_done(&d) && !ucddl_enc(&e, m, a))
		e.len = SIZE_MAX;
	free(a);
	free(mem);

	return e.len;
}

int main()
{
	static char line[1 << 20];
	static uint8_t buf[1 << 18], buf2[1 << 18];

	while (fgets(line, sizeof(line), stdin) != NULL) {
		char    *hex = strchr(line, ' ') + 1;
		size_t   len = strspn(hex, "0123456789abcdef") / 2;
		uint8_t *in  = malloc(len + !len);
		const struct ucddl_msg *m = msgs[atoi(line)];

		indef = line[0] == '+';

		for (size_t i = 0; i < len; i++) {
			unsigned v;

			sscanf(&hex[2 * i], "%%2x", &v);
			in[i] = v;
		}

		size_t n = again(m, in, len, buf, sizeof(buf));
		printf(n == 0 ? "-" : n == SIZE_MAX ? "not encoded" : "");
		for (size_t i = 0; i < n && n != SIZE_MAX; i++)
			printf("%%02x", buf[i]);
		printf("\\n");

		// Damaged: what is accepted and encoded is stable
		for (int i = 0; i < 50 && len > 0; i++) {
			uint8_t old = in[rand() %% len], *p = memchr(in, old, len);

			*p = rand();
			n = again(m, in, len, buf, sizeof(buf));
			if (n > 0 && n != SIZE_MAX && (again(m, buf, n, buf2, sizeof(buf2)) != n || memcmp(buf, buf2, n) != 0))
				abort();
			*p = old;
		}
		free(in);
	}

	return 0;
}
"""


def test_random(tmp_path):
    schemas = [Schema(random.Random(SEED * 1000 + i)) for i in range(COUNT)]
    for i, s in enumerate(schemas):
        (tmp_path / f"x{i}.cddl").write_text(s.cddl)
        (tmp_path / f"x{i}.options").write_text("\n".join(s.options))
        h, c = ucddl.Compiler(s.cddl, "\n".join(s.options), f"x{i}").generate(f"x{i}", names=True)
        (tmp_path / f"x{i}.h").write_text(h)
        (tmp_path / f"x{i}.c").write_text(c)
    names = [f"x{i}_{s.root.text}" for i, s in enumerate(schemas)]
    (tmp_path / "main.c").write_text(MAIN % ("\n".join(f'#include "x{i}.h"' for i in range(COUNT)),
                                             " ".join(f"struct {n} {n};" for n in names), ", ".join(f"&{n}_msg" for n in names)))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-Wno-format-security", "-g", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", f"-I{CORE}", "-o", tmp_path / "x", *tmp_path.glob("*.c"), *CORE.glob("*.c")],
                   check=True)

    cases = [(i, s.root.value(), True) for i, s in enumerate(schemas) for _ in range(50)]
    cases += [(i, v, False) for i, s in enumerate(schemas) for v in s.root.bad]
    r = subprocess.run([tmp_path / "x"], input="".join(f"{i} {encoded(v).hex()}\n" for i, v, _ in cases), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-3000:]
    lines = r.stdout.splitlines()
    assert len(lines) == len(cases)
    # The same with indefinite lengths
    rand = random.Random(SEED)
    data = [indefinite(rand, v, rand.choice([.3, 1]), False) for _, v, _ in cases]
    r = subprocess.run([tmp_path / "x"], input="".join(f"+{i} {x.hex()}\n" for (i, _, _), x in zip(cases, data)), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-3000:]
    for (i, v, good), x, one, two in zip(cases, data, lines, r.stdout.splitlines(), strict=True):
        assert one == two, f"{tmp_path}/x{i}.cddl {x.hex()}"
    for (i, v, good), line in zip(cases, lines):
        assert line == (encoded(v).hex() if good else "-"), f"{tmp_path}/x{i}.cddl {'' if good else 'must refuse '}{v}"
