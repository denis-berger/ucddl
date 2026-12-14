# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""ucddl.py --direct against the tables: random CDDL in what --direct supports, both in one program. The decoders get random CBOR,
valid or not, the encoders random structures: same result, same structure, same bytes. Same needs as test_ucddl.py.

    pytest test_direct.py            # always the same files
    SEED=7 COUNT=100 pytest test_direct.py
"""
import contextlib
import io
import os
import random
import subprocess
import sys
from pathlib import Path

import cbor2
import pytest

HERE = Path(__file__).parent
CORE = HERE.parent / "src"
sys.path.insert(0, str(HERE.parent / "tools"))

import ucddl  # noqa: E402

SEED, COUNT = int(os.environ.get("SEED", 1)), int(os.environ.get("COUNT", 40))
CASES = 300         # messages for each schema
WRONG = ["x", b"x", [], {}, None, 1.5, True, -1, 2**64 - 1, cbor2.CBORTag(1, 0)]


class Many:
    """A list or a map of the same items, of random lengths."""
    def __init__(self, item, lengths, pairs=None):
        self.item, self.lengths, self.pairs = item, lengths, pairs


class Wrap:
    """In a tag (number), or in a byte string (None)."""
    def __init__(self, number, values):
        self.number, self.values = number, values


class Select:
    """Number and content, 2 items of an array: [(number, values)]."""
    def __init__(self, alts):
        self.alts = alts


class Group:
    """Fields together: [(key in a map, values)]."""
    def __init__(self, members):
        self.members = members


class Tail(Many):
    """Items at the end of an array, without their own header."""


class Enc:
    """Already encoded."""
    def __init__(self, data):
        self.data = data


def floats(r):
    """Floats in 2, 4 or 8 bytes, as they fit, and integers."""
    out = []
    for v in [0.0, -0.0, 1.5, -2.25, 0.1, 1e300, -1e-300, 65504.0, 65520.0, 1e-8, 3.4e38, 3.5e38, 1e-45, 6e-8, float("inf"), -float("inf"), float("nan")]:
        for size, code, fmt in ((2, 0xf9, ">e"), (4, 0xfa, ">f"), (8, 0xfb, ">d")):
            try:
                data = ucddl.struct.pack(fmt, v)
            except OverflowError:
                continue
            if size == 8 or ucddl.struct.unpack(fmt, data)[0] == v or v != v:
                out.append(Enc(bytes([code]) + data))
    # NaN with a payload, a signaling one
    out += [Enc(bytes.fromhex("f97c01")), Enc(bytes.fromhex("fa7f800001")), Enc(bytes.fromhex("fbfff0000000000001"))]
    return r.sample(out, 12) + [0, 1, -1, 2**53 + 1, 2**64 - 1, -2**63, 16777217, "x"]


def indefinite(r, data):
    """Some arrays and maps of an indefinite length. The same if it is not one item."""
    out = bytearray()

    def item(i):
        start, b = i, data[i]
        major, ai = b >> 5, b & 31
        i += 1
        if ai < 24:
            n = ai
        elif ai < 28:
            k = 1 << ai - 24
            if i + k > len(data):
                raise IndexError
            n = int.from_bytes(data[i:i + k], "big")
            i += k
        else:
            raise IndexError
        if major in (0, 1, 7):
            out.extend(data[start:i])
        elif major in (2, 3):
            if i + n > len(data):
                raise IndexError
            out.extend(data[start:i + n])
            i += n
        elif major == 6:
            out.extend(data[start:i])
            i = item(i)
        else:
            indef = r.random() < .4
            out.extend(bytes([0x9f if major == 4 else 0xbf]) if indef else data[start:i])
            for _ in range(n * (major - 3)):
                i = item(i)
            if indef:
                out.append(0xff)
        return i

    try:
        end = item(0)
    except IndexError:
        return data
    return bytes(out) + data[end:]


class Gen:
    """CDDL of one root, its options, and values for it, most of them valid."""
    def __init__(self, r):
        self.r, self.n, self.rules, self.options = r, 0, [], []
        if r.random() < .25:
            # Not a structure: form INNER
            self.root = self.name("r")
            text, values, _ = self.type(0, self.root, fixed=False)
            self.rules.append(f"{self.root} = {text}")
            self.values = (None, values, None)
        else:
            self.root, self.values = self.struct(0)
        self.cddl = "\n".join(reversed(self.rules)) + "\n"

    def name(self, what):
        self.n += 1
        return f"{what}{self.n}"

    def around(self, low, high):
        return [low - 1, low, low + 1, high - 1, high, high + 1, self.r.randint(low, high)]

    def type(self, depth, path, item=False, fixed=True):
        """CDDL, values to try (valid or not), default. path: for the options. item: of a list, without options. fixed: a constant
        cannot be a root."""
        r = self.r
        kinds = ["uint", "size", "range", "int", "int64", "bool", "true", "enum", "gaps", "bstr", "tstr", "ne"]
        if not item:
            kinds += ["fixed"] * fixed + ["bytes", "mask", "bits", "list", "list", "pairs"] + ["raw"] * fixed
        if depth < 3:
            kinds += ["tag", "cbor", "choice"]
        kinds += ["float"] * 2
        if not item and path:
            kinds += ["typed", "ptr"] * (depth < 2) + ["tree"]
        match r.choice(kinds + ["msg"] * (depth < 2)):
            case "uint":
                return "uint", [0, 23, 24, 255, 256, 65535, 2**32 - 1, 2**32, 2**64 - 1, -1], 0
            case "size":
                n = r.choice([1, 2, 4])
                return f"uint .size {n}", [0, 2**(8 * n) - 1, 2**(8 * n), 7], 1
            case "range":
                low = r.choice([0, 1, 5, 300])
                high = low + r.choice([1, 10, 1000, 100000])
                return f"{low}..{high}", self.around(low, high), low
            case "int":
                low, high = -r.choice([1, 100, 40000]), r.choice([0, 7, 1250, 2**31 - 1])
                return f"{low}..{high}", self.around(low, high) + [-2**31 - 1], low
            case "int64":
                low, high = -r.choice([5 * 10**9, 2**63]), r.choice([5 * 10**9, 2**63 - 1])
                return f"{low}..{high}", self.around(low, high) + [0], 0
            case "bool":
                return "bool", [True, False], None
            case "true":
                return "true", [True, False], None
            case "enum" | "gaps":
                e = self.name("e")
                numbers = [0, 1, 2] if r.random() < .5 else sorted(r.sample(range(-3, 12), 3))
                self.rules.append(f"{e} = &(" + ", ".join(f"{e}-{i}: {v}" for i, v in enumerate(numbers)) + ")")
                return e, list(range(numbers[0] - 1, numbers[-1] + 2)), numbers[1]
            case "fixed":
                v = r.choice([7, 300, -2, '"ok"'])
                good = v.strip('"') if isinstance(v, str) else v
                return str(v), [good, good, 8, "no"], None
            case "bstr" | "tstr" as t:
                low, high = r.choice([None, (0, 4), (1, 8), (2, 30)]) or (None, None)
                text = t + (f" .size ({low}..{high})" if low is not None else "")
                lengths = [0, 1, 5, 40] if low is None else self.around(low, high)
                make = (lambda n: "a" * n) if t == "tstr" else (lambda n: bytes(range(n)))
                return text, [make(max(n, 0)) for n in lengths], None
            case "bytes":
                n = r.choice([1, 4, 16])
                self.options.append(f"{path} inline")
                return f"bstr .size {n}", [bytes(range(n)), bytes(n - 1), bytes(n + 1), "x"], None
            case "mask":
                m = self.name("m")
                numbers = sorted(r.sample(range(0, 40), 3))
                self.rules.append(f"{m} = &(" + ", ".join(f"{m}-{i}: {v}" for i, v in enumerate(numbers)) + ")")
                good = [0, *(1 << b for b in numbers), sum(1 << b for b in numbers)]
                return f"uint .bits {m}", good + [1 << 41, good[-1] | 2 << numbers[0], -1], 0
            case "bits":
                low, high = r.choice([(0, 7), (0, 31), (3, 40), (0, 63)])
                count = r.choice(["*", "1*", "*3", "2*4"])
                self.options.append(f"{path} bits=u{next(b for b in (8, 16, 32, 64) if high < b)}")
                values = [low, high, low - 1, high + 1, (low + high) // 2]
                return f"[{count} {low}..{high}]", [Many(values, [0, 1, 2, 3, 4, 5])], None
            case "list":
                most = r.choice([1, 3, 8])
                least = r.choice([0, 0, 1, most])
                text, values, _ = self.type(depth + 1, None, True)
                if r.random() < .15:
                    text, values = f"{text} / null", values + [None]
                self.options.append(f"{path} max={most}")
                count = "*" if not least else f"{least}*"
                return f"[{count} {text}]", [Many(values, [0, 1, least, most, most + 1])], None
            case "pairs":
                most = r.choice([1, 3, 8])
                text, values, _ = self.type(depth + 1, None, True)
                key = r.choice(["uint", "tstr", "0..9"])
                keys = {"uint": [0, 1, 2, 100, 2**40, -1], "tstr": ["a", "bc", "", 1], "0..9": [0, 5, 9, 10, "a"]}[key]
                self.options.append(f"{path} max={most}")
                return f"{{* {key} => {text}}}", [Many(values, [0, 1, most, most + 1], keys)], None
            case "msg":
                name, values = self.struct(depth + 1)
                return name, [values], None
            case "ptr":
                name, values = self.struct(depth + 1)
                self.options.append(f"{path} ptr")
                return name, [values], None
            case "tree":
                # Inside itself: a pointer
                t = self.name("t")
                self.rules.append(f"{t} = [{t}-v: uint, ? {t}-next: {t}]")
                deep = [1]
                for i in range(12):
                    deep = [i, deep]
                return t, [[1], [1, [2]], [1, [2, [3, [4]]]], deep, [1, "x"], [1, []], [1, [2, 3]]], None
            case "float":
                text, option = r.choice([("float16", None), ("float32", None), ("float64", None), ("float", "f32"), ("float", "f64"),
                                         ("number", "f32"), ("number", "f64"), ("-1.5..100.25", "f32"), ("0.0..1e10", "f64"),
                                         ("float32 .lt 0.0", None), ("float64 .ge -0.0", None), ("number .gt 2.5", "f32"), ("float16 .le 1.0", None)])
                if option and not path:
                    text, option = "float32", None       # no options for an item
                if option:
                    self.options.append(f"{path} type={option}")
                default = r.choice([0.0, 1.5, -0.0, 0.25]) if "16" in text or "32" in text or option == "f32" else 0.0
                return text, floats(r), default if text in ("float16", "float32", "float64") or option else None
            case "typed":
                tag = r.choice([64, 69, 70, 71, 72, 77, 85, 86])
                size = ucddl.Compiler.typed_size(tag)
                most = r.choice([1, 3, 8])
                self.options.append(f"{path} max={most}")
                lengths = [0, 1, size, size * most, size * most + size, size + 1]
                return f"#6.{tag}(bstr)", [Wrap(tag, [bytes(range(n)) for n in lengths]), Wrap(tag + 1, [bytes(size)]), b"ab"], None
            case "ne":
                text, v, values = r.choice([("uint", 5, [0, 4, 5, 6, 300]), ("tstr", '"ab"', ["ab", "a", "abc", ""]),
                                            ("(-5..5)", 2, [-6, -5, 1, 2, 3, 5, 6]), ("int", -1, [-2, -1, 0, 7])])
                return f"{text} .ne {v}", values, None
            case "raw":
                self.options.append(f"{path} raw")
                return "any", [*WRONG, [1, [2]], {"a": b"b"}], None
            case "tag":
                n = r.choice([1, 24, 1000, 70000, 2**32 - 1])
                text, values, _ = self.type(depth + 1, path, item)
                return f"#6.{n}({text})", [Wrap(n, values), Wrap(n + 1, values), *values[:1]], None
            case "cbor":
                text, values, _ = self.type(depth + 1, path, item)
                return f"bstr .cbor ({text})", [Wrap(None, values), b"", b"\x01"], None
            case "choice":
                # Rules for the alternatives: a choice needs their names
                c, alts, values = self.name("c"), [], []
                for _ in range(r.randint(2, 3)):
                    a = self.name("a")
                    text, more, _ = self.type(depth + 1, None, True)
                    self.rules.append(f"{a} = {text}")
                    alts.append(a)
                    values += more
                self.rules.append(f"{c} = " + " / ".join(alts))
                return c, values, None

    def struct(self, depth):
        r, name = self.r, self.name("s")
        is_map = r.random() < .6
        # Array with optional or repeated items before others, groups: forms SEQ and GROUP
        seq = not is_map and r.random() < .4
        fields, lines = [], []
        count = r.randint(1, 6)
        pool = list(range(0, 24)) + [24, 200] + ['"a"', '"bc"', 1000, -3, 70000] * (r.random() < .3)
        keys = r.sample(pool, count + 3)
        tail = not is_map and not seq and r.random() < .2
        for i in range(count):
            f = f"{name}-f{i}"
            if tail and i == count - 1:
                # Items at the end, without a header
                most = r.choice([1, 3, 8])
                least = r.choice([0, 1, most])
                text, values, _ = self.type(depth + 1, None, True)
                self.options.append(f"{name}.{f} max={most}")
                lines.append(f"{'*' if not least else f'{least}*'} {f}: {text}")
                fields.append((None, [Tail(values, [0, 1, least, most, most + 1])], False))
                continue
            if not is_map and r.random() < .15:
                # Group choice: number, then content
                g, alts = self.name("g"), []
                for number in sorted(r.sample(range(0, 20), r.randint(1, 3))):
                    text, values, _ = ("null", [None], None) if r.random() < .15 else self.type(depth + 1, None, True)
                    alts.append((number, text, values))
                self.rules.append(f"{g} = (" + " // ".join(f"{number}, {text}" for number, text, _ in alts) + ")")
                optional = r.random() < .3 and (seq or i == count - 1 and not tail)
                lines.append(f"{'? ' if optional else ''}{g}")
                fields.append((None, [Select([(number, values) for number, _, values in alts])], optional))
                continue
            if (is_map or seq) and r.random() < .15:
                # Optional group: all its fields or none
                members, texts = [], []
                for j in range(r.randint(1, 3)):
                    m = f"{f}m{j}"
                    text, values, _ = self.type(depth + 1, f"{name}.{m}")
                    members.append((keys[count + j] if is_map else None, values))
                    texts.append(f"{m} => {text}" if is_map else f"{m}: {text}")
                    if is_map:
                        self.rules.append(f"{m} = {keys[count + j]}")
                lines.append(f"? ({', '.join(texts)})")
                fields.append((None, [Group(members)], True))
                if is_map:
                    break       # its keys are those after count
                continue
            if seq and r.random() < .3:
                # Group, repeated or not, or a list of groups
                g, members, texts = self.name("g"), [], []
                for j in range(r.randint(1, 3)):
                    text, values, _ = self.type(depth + 1, None, True)
                    members.append((None, values))
                    texts.append(f"{g}-m{j}: {text}")
                self.rules.append(f"{g} = ({', '.join(texts)})")
                group = Group(members)
                most = r.choice([1, 3])
                match r.choice(["one", "repeat", "list"]):
                    case "one":
                        lines.append(g)
                        fields.append((None, [group], False))
                    case "repeat":
                        self.options.append(f"{name}.{g} max={most}")
                        lines.append(f"* {g}")
                        fields.append((None, [Tail([group], [0, 1, most, most + 1])], False))
                    case "list":
                        self.options.append(f"{name}.{f} max={most}")
                        lines.append(f"{f}: [* {g}]")
                        fields.append((None, [Many([group], [0, 1, most, most + 1])], False))
                continue
            if seq and r.random() < .2:
                # Repeated items
                most = r.choice([1, 3])
                least = r.choice([0, 1])
                text, values, _ = self.type(depth + 1, None, True)
                self.options.append(f"{name}.{f} max={most}")
                lines.append(f"{'*' if not least else '+'} {f}: {text}")
                fields.append((None, [Tail(values, [0, 1, most, most + 1])], False))
                continue
            text, values, default = self.type(depth, f"{name}.{f}")
            optional = r.random() < .4 and (is_map or seq or i == count - 1) and not tail
            # Not for those that have options, nor masks
            null = r.random() < .15 and not optional and not any(o.startswith(f"{name}.{f} ") for o in self.options) and " .bits" not in text
            if null:
                text, values = f"{text} / null", values + [None]
            if optional and default is not None and r.random() < .3 and " .size" not in text:
                text = f"({text}) .default {default}"
            else:
                default = None
            if is_map:
                lines.append(f"{'? ' if optional else ''}{f} => {text}")
                self.rules.append(f"{f} = {keys[i]}")
            else:
                lines.append(f"{'? ' if optional else ''}{f}: {text}")
            fields.append((keys[i], values, optional))
        others = None
        if is_map and r.random() < .15:
            # The other entries of the map, in a list
            key = r.choice(["tstr", "int"])
            text, values, _ = self.type(depth + 1, None, True)
            most = r.choice([1, 3])
            self.options.append(f"{name}.{key} max={most}")
            lines.append(f"* {key} => {text}")
            others = Many(values, [0, 1, most, most + 1], {"tstr": ["x", "yz", ""], "int": [-7, 40, 41, 2**40]}[key])
        body = ", ".join(lines)
        if is_map and len(fields) > 1 and r.random() < .1 and all(isinstance(v[0], (int, str)) or not isinstance(v[0], Group) for _, v, _ in fields) \
                and all(k is not None for k, _, _ in fields) and not others:
            # Not empty: one of them at least
            body = "+ (" + " // ".join(x.removeprefix("? ") for x in lines) + ")"
            fields = [(k, v, True) for k, v, _ in fields]
        self.rules.append(f"{name} = {'{' if is_map else '['} {body} {'}' if is_map else ']'}")
        return name, (is_map, fields, others)

    def one(self, v):
        """Encoded value: a structure, a list, or a plain value."""
        r = self.r
        if isinstance(v, Enc):
            return v.data
        if isinstance(v, tuple):
            return self.value(v)
        if isinstance(v, Wrap):
            inner = self.one(r.choice(v.values))
            if v.number is not None:
                return ucddl.head(6, v.number) + inner
            # A byte string with a wrong content, sometimes
            inner = r.choice([inner] * 8 + [inner + b"\x00", inner[:-1]])
            return ucddl.head(2, len(inner)) + inner
        if isinstance(v, Many):
            items = self.items(v)
            if v.pairs:
                return ucddl.head(5, len(items)) + b"".join(cbor2.dumps(r.choice(v.pairs)) + x for x in items)
            return ucddl.head(4, len(items)) + b"".join(items)
        return cbor2.dumps(v)

    def parts(self, v):
        """Items of an array: several for a group or a group choice."""
        r = self.r
        if isinstance(v, Group):
            # Sometimes one is missing
            return [x for _, values in v.members if r.random() < .97 for x in self.parts(r.choice(values))]
        if isinstance(v, Select):
            number, inner = r.choice(v.alts)
            number = number if r.random() < .9 else r.choice([number + 1, 255, 256])
            return [cbor2.dumps(number)] + [self.one(r.choice(inner))] * (r.random() < .97)
        if isinstance(v, Tail):
            return self.items(v)
        return [self.one(v)]

    def items(self, v):
        n = self.r.choice(v.lengths)
        return [x for _ in range(max(n, 0)) for x in self.parts(self.r.choice(v.item))]

    def value(self, model):
        """Encoded CBOR: valid most of the time."""
        r = self.r
        if r.random() < .03:
            return cbor2.dumps(r.choice(WRONG))
        if model[0] is None:
            return self.one(r.choice(model[1]))
        is_map, fields, others = model
        items = []
        for key, values, optional in fields:
            if (optional or r.random() < .03) and r.random() < .5:
                continue
            v = r.choice(values) if r.random() < .97 else r.choice(WRONG)
            if is_map and isinstance(v, Group):
                items += [(k, self.one(r.choice(x))) for k, x in v.members if r.random() < .95]
            elif is_map:
                items.append((key, self.one(v)))
            else:
                items += [(0, x) for x in self.parts(v)]
        if is_map:
            if others:
                items += [(r.choice(others.pairs), self.one(r.choice(others.item))) for _ in range(r.choice(others.lengths))]
            if r.random() < .1:
                items.append((r.choice([30, 31, 1000]), cbor2.dumps(5)))
            if r.random() < .05:
                items.append(("z", cbor2.dumps(1)))
            if items and r.random() < .05:
                items.append(r.choice(items))
            r.shuffle(items)
            return ucddl.head(5, len(items)) + b"".join(cbor2.dumps(k) + v for k, v in items)
        if r.random() < .1:
            items.append((0, cbor2.dumps(r.choice([1, "x"]))))
        if items and r.random() < .05:
            items.pop()
        return ucddl.head(4, len(items)) + b"".join(v for _, v in items)


def mutate(c, rule, path, out, depth=0):
    """C that changes the fields of the structure at random: values near their limits, or any."""
    form, fields = c.parsed[rule]
    if form in ("CHOICE", "FIRST", "SELECT"):
        # Another alternative: from zero, as the members share their place
        keys = ", ".join(f.key for f in fields)
        out += [f"if (pick(4) == 0) {{ memset(&{path}, 0, sizeof({path})); {path}.type = (uint8_t[]){{ {keys}, 254 }}[pick({len(fields) + 1})]; }}",
                f"switch ({path}.type) {{"]
        for f in fields:
            inner = []
            mutate_field(c, f, f"{path}.{f.name}", f"{path}.{f.has}" if f.has else None, inner, depth)
            out += [f"case {f.key}:", *("\t" + x for x in inner), "\tbreak;"]
        out.append("}")
        return
    for f in fields:
        if f.group:
            out.append(f"if (pick(4) == 0) {path}.{f.group} = pick(2);")
        mutate_field(c, f, f"{path}.{f.name}", f"{path}.{f.has}" if f.has else None, out, depth)


def mutate_field(c, f, v, has, out, depth):
    k = f.kind
    if f.count and f.kind.kind == "TYPED":
        has = f"{v.rsplit('.', 1)[0]}.{f.has}"
    elif has and not f.count:
        out.append(f"if (pick(4) == 0) {has} = pick(2);")
    match f.handler:
        case "UINT" | "INT" | "INT64" | "ENUM":
            low, high = (k.low, k.high) if k.low is not None else c.d_type(f)
            some = sorted({low, high, low - 1, high + 1, 0, 1, -1, *(k.values or ())})
            ctype = "int64_t" if low < 0 or k.kind == "INT" else "uint64_t"
            lits = ", ".join(f"({ctype}){c.d_int(x) if ucddl.INT64[0] <= x < 2**64 else 0}" for x in some)
            out.append(f"if (pick(2) == 0) {{ static const {ctype} some[] = {{ {lits} }}; {v} = some[pick(sizeof(some) / sizeof(some[0]))]; }}")
        case "BOOL":
            out.append(f"if (pick(2) == 0) {v} = pick(2);")
        case "BSTR" | "TSTR":
            out.append(f"if (pick(2) == 0) {{ {v}.len = pick(34); {v}.p = {v}.len || pick(2) ? pool : NULL; }}")
        case "BYTES":
            out.append(f"if (pick(2) == 0) {v}[pick({f.size})] = pick(256);")
        case "RAW":
            out.append(f"if (pick(4) == 0) {{ {v}.len = pick(3); {v}.p = {v}.len ? pool : NULL; }}")
        case "MASK":
            out.append(f"if (pick(2) == 0) {v} = pick(2) ? ({v} | ((uint64_t)1 << pick(8 * sizeof({v})))) : (pick(2) ? 0 : {v} & ({v} - 1));")
        case "BITS":
            out.append(f"if (pick(2) == 0) {v} = pick(2) ? ({v} ^ ((uint64_t)1 << pick({k.bits}))) : (pick(3) == 0 ? 0 : {v} & ({v} - 1));")
        case "MSG":
            mutate(c, k.rule, v, out, depth)
        case "PTR":
            out.append(f"if (pick(6) == 0) {v} = NULL;")
        case "FLOAT" | "HALF" | "NUMF":
            ctype = "double" if f.size == 8 else "float"
            some = ["0.0", "-0.0", "1.5", "-2.25", "65504.0", "65520.0", "1e-8", "3.4e38", "INFINITY", "-INFINITY", "NAN", "6e-8"]
            if k.low is not None:
                some += [repr(float(x)) for x in (k.low, k.high) if abs(x) < 3e38]
            out += [f"if (pick(2) == 0) {{ static const {ctype} some[] = {{ {', '.join(some)} }}; {v} = some[pick(sizeof(some) / sizeof(some[0]))]; }}",
                    f"if (pick(4) == 0) ((uint8_t *)&{v})[pick(sizeof({v}))] ^= (uint8_t)(1 << pick(8));"]
        case "TYPED":
            out += [f"if (pick(3) == 0) {has} = pick({k.high + 2});", f"if (pick(2) == 0) ((uint8_t *){v})[pick(sizeof({v}))] ^= (uint8_t)(1 << pick(8));"]
        case "LIST" | "REPEAT":
            j = f"j{depth}"
            out.append(f"if (pick(3) == 0) {has} = pick({k.high + 2});")
            inner = []
            for item, iv, ihas in c.d_items(f, v, j):
                mutate_field(c, item, iv, ihas, inner, depth + 1)
            out += [f"for (int {j} = 0; {j} < {k.high}; {j}++) {{", *("\t" + x for x in inner), "}"]


MAIN = r"""
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ucbor-indef.h"

%s

// Unused without an encoder
__attribute__((unused)) static const uint8_t pool[40] = "0123456789abcdefghijklmnopqrstuvwxyz";
static _Alignas(8) uint8_t mem[2][4096];          // of ucbor_dec_mem(): 0 for the decoder, 1 for a copy
static unsigned      bad;

__attribute__((unused)) static unsigned pick(unsigned n)
{
	return (unsigned)rand() %% n;
}

static void fail(int i, const char *what, const uint8_t *buf, size_t len)
{
	printf("x%%d %%s ", i, what);
	for (size_t j = 0; j < len; j++)
		printf("%%02x", buf[j]);
	printf("\n");
	bad++;
}

%s

int main(void)
{
	static char    line[1 << 18];
	static uint8_t buf[1 << 17];

	srand(1);
	while (fgets(line, sizeof(line), stdin)) {
		int i, at;
		size_t len = 0;
		unsigned x;

		if (sscanf(line, "%%d %%n", &i, &at) != 1)
			return 2;
		while (sscanf(line + at + 2 * len, "%%2x", &x) == 1)
			buf[len++] = (uint8_t)x;

		switch (i) {
%s
		}
	}

	return bad != 0;
}
"""

RUN = r"""
static void run%(i)d(int i, const uint8_t *buf, size_t len)
{
	struct %(t)s a;
	struct %(d)s b;
	bool ra = false;

	// Both in the same memory, so that the pointers are the same: the second one after a copy of the first one
	for (int indef = 1; indef >= 0; indef--) {
		struct ucbor_dec da, db;
		size_t  size  = 16 + len * 37 %% sizeof(mem[0]);
		uint8_t depth = (uint8_t)(len %% 12);

		if (indef) {
			ucbor_dec_init_indef(&da, buf, len);
			ucbor_dec_init_indef(&db, buf, len);
		} else {
			ucbor_dec_init(&da, buf, len);
			ucbor_dec_init(&db, buf, len);
		}
		memset(mem[0], 0, sizeof(mem[0]));
		ucbor_dec_mem(&da, mem[0], size, depth);
		ra = ucddl_dec(&da, &%(t)s_msg, &a);
		memcpy(mem[1], mem[0], sizeof(mem[0]));
		memset(mem[0], 0, sizeof(mem[0]));
		ucbor_dec_mem(&db, mem[0], size, depth);
		bool rb = %(d)s_dec(&db, &b);
		// Fewer checks: only what the tables accept, with definite lengths, is the same
		if (%(loose)d) {
			// --lean in a soft field: what the tables refuse there can be accepted
%(soft)s
			if (ra && !indef &&(!rb || da.p != db.p || memcmp(&a, &b, sizeof(a)) != 0 || da.mem != db.mem ||
								 memcmp(mem[0], mem[1], sizeof(mem[0])) != 0))
				fail(i, "dec loose", buf, len);
		}
		// After an error, the memory used does not matter
		else if (ra != rb || da.p != db.p || da.err != db.err)
			fail(i, indef ? "dec indef" : "dec", buf, len);
		else if (ra && (memcmp(&a, &b, sizeof(a)) != 0 || da.mem != db.mem || memcmp(mem[0], mem[1], sizeof(mem[0])) != 0))
			fail(i, indef ? "dec indef value" : "dec value", buf, len);
	}
	if (!ra)
		return;

#if %(enc)d
	for (int k = 0; k < 6; k++) {
		struct %(t)s x = a;
		static uint8_t ea[1 << 17], eb[1 << 17];

		if (k > 0) {
%(mutate)s
		}
		memcpy(&b, &x, sizeof(b));

		size_t sizes[] = { 0, 1, 2, 5, 9, 40, 512, sizeof(ea) };
		for (size_t n = 0; n < sizeof(sizes) / sizeof(sizes[0]); n++) {
			struct ucbor_enc e1, e2;

			ucbor_enc_init(&e1, ea, sizes[n]);
			ucbor_enc_init(&e2, eb, sizes[n]);
			bool w1 = ucddl_enc(&e1, &%(t)s_msg, &x);
			bool w2 = %(d)s_enc(&e2, &b);
			// Without the limits, only what the tables write. --lean does not rewind after a failure.
			if ((%(limits)d || w1) && (w1 != w2 || ((w1 || !%(lean)d) && e1.len != e2.len) || (w1 && memcmp(ea, eb, e1.len) != 0)))
				fail(i, "enc", buf, len);
		}
	}
#endif
}
"""


def options_of(g):
    if isinstance(g.options, str):
        return g.options
    lines = {g.root: ["root"]}
    for line in g.options:
        path, word = line.split()
        lines.setdefault(path, []).append(word)
    return "\n".join(f"{path} {' '.join(words)}" for path, words in lines.items())


def accepted(g):
    """The tables accept it: some random choices cannot be told apart, for example."""
    try:
        ucddl.Compiler(g.cddl, options_of(g), "t").generate("t")
        return True
    except SystemExit:
        return False


def test_direct(tmp_path):
    gens = [g for g in (Gen(random.Random(SEED * 1000 + i)) for i in range(COUNT * 2)) if accepted(g)][:COUNT]
    assert len(gens) == COUNT
    compare(tmp_path, gens)


def test_no_enc_limits(tmp_path):
    """--no-enc-limits: what the tables encode, the same bytes. The rest is not compared, only run."""
    gens = [g for g in (Gen(random.Random(SEED * 1000 + i)) for i in range(COUNT * 2)) if accepted(g)][:COUNT]
    compare(tmp_path, gens, enc_limits=False)


# A soft field: refused, it is as absent, and the rest of the message is decoded
SOFT = [
    ("""r = { one => uint, ? two => s, ? three => [* s], ? four => s }
s = { zero => 0..9, ? one => tstr, ? two => [* 1..40], ? three => t }
t = { zero => bool }
zero = 0
one = 1
two = 2
three = 3
four = 4
""", "r root=dec\nr.one type=u32\nr.two soft\nr.four soft\nr.three max=2\ns.two bits=u64",
     lambda g: {1: g.r.choice([5, "x"]), **{k: g.r.choice([{0: 3}, {0: 10}, {0: 1, 1: "ab", 2: [1, 40]}, {0: 2, 2: [0]}, {0: 4, 3: {0: g.r.choice([True, 1])}},
                                                          {0: 5, 0x10: 1}, [], "s", None]) for k in (2, 4) if g.r.random() < .7}}
     | ({3: [{0: 1}] * g.r.randint(0, 3)} if g.r.random() < .3 else {})),
]


def test_soft(tmp_path):
    compare(tmp_path, [schemas_fixed(i, cddl, options, make) for i, (cddl, options, make) in enumerate(SOFT)], enc=False)


def schemas_fixed(i, cddl, options, make):
    # Sometimes {0: 3} with its key twice: refused by the tables, accepted by --lean
    dup = lambda g, b: b.replace(b"\xa1\x00\x03", b"\xa2\x00\x03\x00\x05") if g.r.random() < .5 else b
    return Fixed(SEED * 100 + i, cddl, options, cddl.split()[0], lambda g: damage(g, dup(g, cbor2.dumps(make(g)))))


def test_lean(tmp_path):
    """--lean and --no-dec-limits: what the tables accept with definite lengths, the same structure. The rest is only run."""
    gens = [g for g in (Gen(random.Random(SEED * 1000 + i)) for i in range(COUNT * 2)) if accepted(g)][:COUNT]
    compare(tmp_path / "a", gens, lean=True)
    compare(tmp_path / "b", gens, dec_limits=False)
    compare(tmp_path / "c", gens, lean=True, dec_limits=False)


def test_lean_tries(tmp_path):
    """The checks stay where a failure is tried again: the choices, the tries. The limits stay in the soft fields."""
    fixed = [Fixed(SEED * 100 + i, cddl, options, cddl.split()[0], make) for i, (cddl, options, make) in enumerate(TRIES + FIRST)]
    compare(tmp_path / "a", fixed, lean=True, dec_limits=False)
    compare(tmp_path / "b", [schemas_fixed(i, cddl, options, make) for i, (cddl, options, make) in enumerate(SOFT)], enc=False, lean=True,
            dec_limits=False)


def compare(tmp_path, gens, enc_limits=True, enc=True, lean=False, dec_limits=True):
    """Both backends of each schema in one program, on CASES messages of g.value(g.values). enc False: decoder only."""
    tmp_path.mkdir(exist_ok=True)
    loose = lean or not dec_limits
    enc_limits = enc_limits and not lean
    includes, runs, cases = [], [], []
    for i, g in enumerate(gens):
        (tmp_path / f"x{i}.cddl").write_text(g.cddl)
        options = options_of(g)
        for prefix, direct in (f"t{i}", False), (f"d{i}", True):
            c = ucddl.Compiler(g.cddl, options, prefix)
            c.D_ONCE = 1 if (i + SEED) % 2 else 99      # ucbor_dec_key() checks the keys seen twice, or the code of each key
            c.D_PEEK = 2 if (i + SEED) % 3 else 99      # a choice reads the tag or the first item to know the alternative, or tries them
            c.D_FIXED = 1 if (i + SEED) % 4 < 2 else 99  # ucbor_dec_fixed(), or the code of each fixed value
            h, code = c.generate(prefix, direct=direct, enc_limits=enc_limits or not direct, lean=lean and direct, dec_limits=dec_limits or not direct,
                                 header=f"{prefix}-tab" if direct and i % 2 else None)
            if direct and i % 2:        # --header: the header of the tables, with the same prefix
                h = ucddl.Compiler(g.cddl, options, prefix).generate(f"{prefix}-tab")[0]
                prefix += "-tab"
            (tmp_path / f"{prefix}.h").write_text(h)
            (tmp_path / f"{prefix}.c").write_text(code)
            includes.append(f'#include "{prefix}.h"')
        soft = [ucddl.c_name(f.name) for f in c.parsed[g.root][1] if f.soft] if lean else []
        out = []
        if enc:
            mutate(c, g.root, "x", out)
        runs.append(RUN % {"i": i, "t": f"t{i}_{ucddl.c_name(g.root)}", "d": f"d{i}_{ucddl.c_name(g.root)}", "limits": enc_limits, "lean": lean, "enc": enc,
                           "loose": loose, "soft": "".join(f"\t\t\tif (a.has_{n} == UCDDL_REFUSED && b.has_{n} == 1) {{\n"
                                                           f"\t\t\t\tb.has_{n} = UCDDL_REFUSED;\n\t\t\t\tmemset(&b.{n}, 0, sizeof(b.{n}));\n\t\t\t}}\n"
                                                           for n in soft),
                           "mutate": "\n".join("\t\t\t" + line for line in out)})
        cases.append(f"\t\tcase {i}: run{i}(i, buf, len); break;")
    (tmp_path / "main.c").write_text(MAIN % ("\n".join(includes), "".join(runs), "\n".join(cases)))
    # --lean: the tables with UCDDL_LEAN, which skip the same checks
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    *(["-DUCDDL_LEAN"] if lean else []), f"-I{CORE}", "-o", tmp_path / "x", *tmp_path.glob("*.c"), *CORE.glob("*.c")], check=True)

    def message(g):
        data = g.value(g.values)
        return (indefinite(g.r, data) if g.r.random() < .3 else data).hex()

    lines = [f"{i} {message(g)}\n" for i, g in enumerate(gens) for _ in range(CASES)]
    (tmp_path / "input.txt").write_text("".join(lines))        # to run it again: ./x < input.txt
    r = subprocess.run([tmp_path / "x"], input="".join(lines), capture_output=True, text=True)
    assert r.returncode == 0 and not r.stdout, f"{tmp_path}\n{r.stdout[:3000]}{r.stderr[-3000:]}"


class Fixed:
    """A schema written by hand, and random arrays of a few values for it."""
    POOL = [0, 1, 300, -1, -70000, "ab", "", True, False, b"x", None]

    def __init__(self, seed, cddl, options, root, make):
        self.r, self.cddl, self.options, self.root, self.make, self.values = random.Random(seed), cddl, options, root, make, None

    def array(self, most=4):
        """Starts with 0, 1 or 2 most of the time: the alternative."""
        first = [self.r.choice([0, 1, 2])] if self.r.random() < .9 else []
        return first + [self.r.choice(self.POOL + [[self.r.choice(self.POOL)]]) for _ in range(self.r.randint(0, most))]

    def value(self, _):
        v = self.make(self)
        return v if isinstance(v, bytes) else cbor2.dumps(v)


# The alternatives overlap: a try that fails leaves values that the next one does not write
FIRST = [
    ("""r = a / b / c
a = [0, x: uint, y: uint, z: tstr]
b = [1, w: bool, ? v: bstr]
c = [2, * int]
""", ["c.v1 max=4"], lambda g: g.array()),
    ("""q = { 1 => r, ? 2 => [* r] }
r = a / b / c
a = [0, x: uint, y: uint, z: tstr]
b = [1, w: bool, ? v: bstr]
c = [2, * int]
""", ["c.v1 max=4", "q.k2 max=3"], lambda g: {1: g.array(), **({2: [g.array() for _ in range(g.r.randint(0, 4))]} if g.r.random() < .7 else {})}),
    # Told apart after a value is written
    ("""r = a / b
a = [x: uint, y: uint, 0]
b = [w: uint, 1, ? v: tstr]
""", [], lambda g: [g.r.choice([5, 300, "x"]), *g.r.sample([0, 1, 7, "ab"], g.r.randint(0, 3))]),
]


def open_map(g):
    entries = [(1, g.r.choice([1, "x"]))] * (g.r.random() < .9)
    entries += [(g.r.choice([3, 300, 2**40, "a", "bc", ""]), g.r.choice([5, -5, "z"])) for _ in range(g.r.randint(0, 6))]
    g.r.shuffle(entries)
    return ucddl.head(5, len(entries)) + b"".join(cbor2.dumps(k) + cbor2.dumps(v) for k, v in entries)


# The decoder tries an item, and goes back if it does not fit: what the try wrote must be the same
TRIES = [
    # A value too large for its field, then taken by the next one
    ("""r = [ ? x: 0..255, y: 256..1000, * z: 0..255, w: 256..1000 ]
""", ["r.z max=3"], lambda g: [g.r.choice([5, 300, 70000, 2**33]) for _ in range(g.r.randint(0, 6))]),
    # The second field of an optional group does not fit
    ("""r = [ ? (a: bool, b: tstr), * c: int ]
""", ["r.c max=3"], lambda g: [g.r.choice([5, 7, "s", True]) for _ in range(g.r.randint(0, 5))]),
    ("""r = [ ? (a: bool, b: tstr, d: bstr), c: int ]
""", [], lambda g: [g.r.choice([5, b"x", "s", True]) for _ in range(g.r.randint(0, 5))]),
    # Keys tried for each entry, a value too large for the first list; a list that needs one entry
    ("""r = { 1 => uint, * (0..255) => int, + tstr => uint }
""", ["r.v1 max=3", "r.tstr max=2"], open_map),
    # Defaults of floats: their bits, -0.0 is not 0.0
    ("""r = { ? 1 => (float32) .default -0.0, ? 2 => (float16) .default -0.0, ? 3 => (float32) .default 1.5, 4 => [? x: (float32) .default -0.0] }
""", [], lambda g: {k: v for k, v in [(1, g.r.choice([0.0, -0.0, 1.5])), (2, g.r.choice([0.0, -0.0])), (3, g.r.choice([1.5, -0.0]))] if g.r.random() < .5}
     | {4: [g.r.choice([0.0, -0.0])] * g.r.randint(0, 1)}),
    # Not empty
    ("""r = { + (a => uint // b => tstr) }
a = 1
b = 2
""", [], lambda g: {k: v for k, v in [(1, g.r.choice([1, "x"])), (2, g.r.choice(["y", 2])), (3, 0)] if g.r.random() < .4}),
]


def test_tries(tmp_path):
    compare(tmp_path, [Fixed(SEED * 100 + i, cddl, options, cddl.split()[0], make) for i, (cddl, options, make) in enumerate(TRIES)])


def test_first(tmp_path):
    compare(tmp_path, [Fixed(SEED * 100 + i, cddl, options, cddl.split()[0], make) for i, (cddl, options, make) in enumerate(FIRST)])


def shared_map(values):
    """Random maps of the keys of values, sometimes with a key twice, sometimes damaged."""
    def make(g):
        entries = [(k, g.r.choice(v)) for k, v in values.items() if g.r.random() < .7]
        if entries and g.r.random() < .2:
            entries.append(g.r.choice(entries))
        g.r.shuffle(entries)
        return damage(g, ucddl.head(5, len(entries)) + b"".join(cbor2.dumps(k) + cbor2.dumps(v) for k, v in entries))
    return make


# The first fields of the alternatives, shared. Not with w: its structure does not start as that of a.
SHARED = [
    ("""r = a / b / c / w
a = { 1 => uint, ? 2 => tstr, ? 3 => [* uint], ? 4 => bool, 10 => 0 }
b = { 1 => uint, ? 2 => tstr, ? 3 => [* uint], ? 4 => bool, 10 => 1, 11 => int }
c = { 1 => uint, ? 2 => tstr, ? 3 => [* uint], ? 4 => bool, 12 => bstr }
w = { 1 => uint, ? 2 => tstr, ? 5 => bool, ? 6 => bool, ? 7 => bool, ? 8 => bool, ? 9 => bool }
""", ["a.k3 max=3", "b.k3 max=3", "c.k3 max=3", "a.k1 type=u32", "b.k1 type=u32", "c.k1 type=u32", "w.k1 type=u32"],
     shared_map({1: [5, -1], 2: ["ab", 3], 3: [[1, 2], [1, 2, 3, 4], 7], 4: [True, 0], 5: [False, 1], 10: [0, 1, 2], 11: [-7, "x"], 12: [b"x", 1],
                 6: [True], 9: [False, 0], 99: [0]})),
    ("""q = x / y
x = { -1 => uint, ? -2 => tstr, ? 0 => float, -3 => 0 }
y = { -1 => uint, ? -2 => tstr, ? 0 => float, -3 => 1, -40 => int }
""", ["x.k_1 type=u32", "y.k_1 type=u32"], shared_map({-1: [5, "x"], -2: ["ab", 3], 0: [1.5, 2], -3: [0, 1, 2], -40: [-7, "x"], 7: [0]})),
]


def test_shared(tmp_path):
    compare(tmp_path, [Fixed(SEED * 100 + i, cddl, options, cddl.split()[0], make) for i, (cddl, options, make) in enumerate(SHARED)])


CSTR = """r = { a => tstr .size (1..5), ? b => tstr, c => tstr / null, ? d => q }
q = [ x: uint .size 1, ? y: tstr .size (0..3) ]
a = 1
b = 2
c = 3
d = 4
"""

CSTR_MAIN = r"""
#include <stdio.h>
#include <stdlib.h>
#include "t.h"
#include "d.h"

static const char *pick(void)
{
	static const char *const some[] = { NULL, "", "a", "abc", "abcde", "abcdef" };

	return some[rand() % 6];
}

int main(void)
{
	unsigned bad = 0, ok = 0;

	for (int k = 0; k < 20000; k++) {
		struct t_r a = { .a = pick(), .b = pick(), .c = pick(), .has_d = rand() & 1, .d = { .x = rand(), .y = pick() } };
		struct d_r b;
		uint8_t ea[64], eb[64];
		struct ucbor_enc e1, e2;
		size_t size = rand() % 2 ? sizeof(ea) : (size_t)(rand() % 20);

		memcpy(&b, &a, sizeof(b));
		ucbor_enc_init(&e1, ea, size);
		ucbor_enc_init(&e2, eb, size);
		bool w1 = ucddl_enc(&e1, &t_r_msg, &a);
		bool w2 = d_r_enc(&e2, &b);
		ok += w1;
		if (w1 != w2 || e1.len != e2.len || (w1 && memcmp(ea, eb, e1.len) != 0))
			bad++;
	}
	printf("%u %u\n", bad, ok);
	return bad != 0;
}
"""


def test_cstr(tmp_path):
    """Encoder only: not in test_direct()."""
    options = "r root=enc\nr.a cstr\nr.b cstr\nr.c cstr\nq.y cstr"
    for prefix, direct in ("t", False), ("d", True):
        h, c = ucddl.Compiler(CSTR, options, prefix).generate(prefix, direct=direct)
        (tmp_path / f"{prefix}.h").write_text(h)
        (tmp_path / f"{prefix}.c").write_text(c)
    (tmp_path / "main.c").write_text(CSTR_MAIN.replace('#include "t.h"', '#include <string.h>\n#include "t.h"'))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    f"-I{CORE}", "-o", tmp_path / "x", *tmp_path.glob("*.c"), *CORE.glob("*.c")], check=True)
    r = subprocess.run([tmp_path / "x"], capture_output=True, text=True)
    bad, ok = map(int, r.stdout.split())
    assert r.returncode == 0 and bad == 0 and ok > 1000, r.stdout + r.stderr[-3000:]


def damage(g, m):
    """A message, sometimes damaged."""
    m = bytearray(m)
    for _ in range(g.r.choice([0, 0, 1, 2])):
        if not m:
            break
        match g.r.randrange(3):
            case 0:
                m[g.r.randrange(len(m))] ^= 1 << g.r.randrange(8)
            case 1:
                del m[g.r.randrange(len(m)):]
            case 2:
                m[g.r.randrange(len(m))] = g.r.choice([0x00, 0x18, 0x40, 0x60, 0x80, 0xa0, 0xf6, 0xff])
    return bytes(m) or b"\x00"


def schemas(cddl, options, roots, make):
    """make(g, root): a message for the root."""
    return [Fixed(SEED * 100 + i, cddl, options, root, lambda g, root=root: damage(g, make(g, root))) for i, root in enumerate(roots)]


def lines(name):
    return [bytes.fromhex(line.split()[-1]) for line in (HERE / name).read_text().splitlines() if line.strip()]


def real():
    """The CDDL files of tests/, and their messages."""
    import test_cose
    import test_public as pub
    import test_recursive as rec
    from test_ucddl import message
    from test_ucddl import dumps as msg_dumps

    cose, edhoc, suit = lines("cose.txt"), lines("edhoc.txt"), lines("suit.txt")
    some = lambda values: lambda g, root: cbor2.dumps(g.r.choice(values[root]))        # noqa: E731
    try_each = [cbor2.dumps([3, 15]), cbor2.dumps([5, 0, 21, 2, -1, "x", 12, True, 12, [1, 2]])]
    senml = [pub.SENML] + [cbor2.dumps([{0: "t", {str: 3, bool: 4}.get(type(x), 2): x} for x in v])
                           for v in ([cbor2.CBORTag(4, [-1, 231])], [2.5, "text"], [True, cbor2.CBORTag(4, [0, -5])], [1, 2**64 - 1, -0.0])]
    gens = schemas((HERE / "cose.cddl").read_text(), test_cose.OPTIONS, test_cose.ROOTS, lambda g, root: g.r.choice(cose))
    gens += schemas((HERE / "edhoc.cddl").read_text() + pub.EDHOC_MORE, pub.EDHOC_OPTIONS, pub.EDHOC, lambda g, root: g.r.choice(edhoc))
    gens += schemas((HERE / "suit.cddl").read_text() + (HERE / "cose.cddl").read_text(), pub.SUIT_OPTIONS, pub.SUIT,
                    lambda g, root: g.r.choice(suit) if root == pub.SUIT[0] else cbor2.dumps([cbor2.loads(g.r.choice(try_each)) for _ in range(g.r.randint(0, 5))]))
    gens += schemas((HERE / "senml.cddl").read_text(), pub.SENML_OPTIONS, ["SenML-Pack"], lambda g, root: g.r.choice(senml))
    gens += schemas(rec.CDDL, rec.OPTIONS, rec.NAMES, some({k: rec.GOOD.get(k, []) + rec.BAD[k] for k in rec.NAMES}))
    gens += schemas((HERE / "msg.cddl").read_text(), (HERE / "msg.options").read_text(), ["all"], lambda g, root: msg_dumps(message(g.r)))
    return gens


def test_real(tmp_path):
    """The CDDL files of tests/, on their messages."""
    compare(tmp_path, real())


class Random(Fixed):
    """A schema of test_random.py."""
    def __init__(self, seed, s):
        super().__init__(seed, s.cddl, "\n".join(s.options), s.root.text, None)
        self.s = s

    def value(self, _):
        import test_random
        v = self.s.root.value() if self.r.random() < .9 or not self.s.root.bad else self.r.choice(self.s.root.bad)
        return damage(self, test_random.encoded(v))


def random_schemas():
    """Those of test_random.py that --direct accepts."""
    import contextlib
    import io

    import test_random
    import signal

    def late(*_):
        raise TimeoutError

    gens, before = [], signal.signal(signal.SIGALRM, late)
    for i in range(COUNT):          # the same ones as test_random.py
        # Its generator does not end for some seeds, 5275 or 16089 for example: a map that cannot be empty, whose fields are always absent
        signal.alarm(10)
        try:
            s = test_random.Schema(random.Random(SEED * 1000 + i))
        except TimeoutError:
            continue
        finally:
            signal.alarm(0)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                ucddl.Compiler(s.cddl, "\n".join(s.options), "d").generate("d", direct=True)
        except SystemExit:
            continue
        gens.append(Random(SEED * 1000 + i, s))
    signal.signal(signal.SIGALRM, before)
    assert len(gens) > COUNT // 2, len(gens)
    return gens


def test_random_schemas(tmp_path):
    compare(tmp_path, random_schemas())


NAMES = r"""
#include <stdio.h>
#include <string.h>

#include "ucddl-text.h"
#include "t.h"
#include "d.h"

static char   text[1 << 16];
static size_t len;

static void put(void *ctx, char c)
{
	(void)ctx;
	if (len < sizeof(text) - 1)
		text[len++] = c;
}

// The JSON of each message with the names of each file: the same
int main(void)
{
	static char    line[1 << 17], first[1 << 16];
	static uint8_t buf[1 << 16];
	unsigned       x;
	int            bad = 0;

	while (fgets(line, sizeof(line), stdin)) {
		size_t n = 0;

		while (sscanf(line + 2 * n, "%%2x", &x) == 1)
			buf[n++] = (uint8_t)x;

		for (int i = 0; i < 2; i++) {
			struct ucbor_dec d;

			ucbor_dec_init(&d, buf, n);
			len = 0;
			bool ok = ucddl_print_json(&d, i ? &d_%(root)s_names : &t_%(root)s_names, put, NULL);
			text[len] = 0;
			if (ok && !i)
				strcpy(first, text);
			else if (i && (ok != (first[0] != 0) || (ok && strcmp(first, text) != 0)))
				bad++;
			if (!ok && !i)
				first[0] = 0;
		}
	}
	printf("%%d\n", bad);

	return bad != 0;
}
"""


def test_names(tmp_path):
    """--names with --direct: the same names as with the tables, and nothing of the tables is needed."""
    from test_ucddl import dumps as msg_dumps
    from test_ucddl import message
    cddl, options = (HERE / "msg.cddl").read_text(), (HERE / "msg.options").read_text()
    for prefix, direct in ("t", False), ("d", True):
        h, code = ucddl.Compiler(cddl, options, prefix).generate(prefix, direct=direct, names=True)
        (tmp_path / f"{prefix}.h").write_text(h)
        (tmp_path / f"{prefix}.c").write_text(code)
    (tmp_path / "main.c").write_text(NAMES % {"root": "all"})
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    f"-I{CORE}", "-o", tmp_path / "x", *tmp_path.glob("*.c"), *CORE.glob("*.c")], check=True)
    r = random.Random(SEED)
    g = Fixed(SEED, "", "", "", None)
    messages = [damage(g, msg_dumps(message(r))) for _ in range(300)]
    out = subprocess.run([tmp_path / "x"], input="".join(m.hex() + "\n" for m in messages), capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr[-2000:]


PRINT_RUN = r"""
static void run%(i)d(int i, const uint8_t *buf, size_t len)
{
	struct %(d)s a;
	struct ucbor_dec d;

	ucbor_dec_init(&d, buf, len);
	ucbor_dec_mem(&d, mem[0], sizeof(mem[0]), 8);
	if (!%(d)s_dec(&d, &a))
		return;
	for (int k = 0; k < 6; k++) {
		struct %(d)s x = a;
		static uint8_t e[1 << 17];
		struct ucbor_enc enc;

		if (k > 0) {
%(mutate)s
		}
		ucbor_enc_init(&enc, e, sizeof(e));
		if (!%(d)s_enc(&enc, &x))
			continue;
		// A raw field holds any bytes: only a message that is the same once decoded and encoded again
		struct %(d)s y;
		struct ucbor_dec dy;
		struct ucbor_enc ey;
		static uint8_t   e2[1 << 17];

		ucbor_dec_init(&dy, e, enc.len);
		ucbor_dec_mem(&dy, mem[1], sizeof(mem[1]), 8);
		if (!%(d)s_dec(&dy, &y))
			continue;
		ucbor_enc_init(&ey, e2, sizeof(e2));
		if (!%(d)s_enc(&ey, &y) || ey.len != enc.len || memcmp(e, e2, enc.len) != 0)
			continue;
%(forms)s
	}
}
"""

PRINT_FORM = r"""
		{
			struct ucbor_dec p;

			ucbor_dec_init(&p, e, enc.len);
			got.len = want.len = 0;
			%(call)s;
			%(d)s_%(form)s(&x, %(buf)sput, &got);
			if (got.len != want.len || memcmp(got.text, want.text, got.len) != 0) {
				fail(i, "%(form)s", e, enc.len);
				printf("  want %%.*s\n  got  %%.*s\n", (int)want.len, want.text, (int)got.len, got.text);
			}
		}"""

PRINT_TOP = r"""
struct text {
	char   text[1 << 16];
	size_t len;
};

static struct text want, got;
static uint8_t     scratch[1 << 17] __attribute__((unused));		// for .cbor only

static void put(void *ctx, char c)
{
	struct text *t = ctx;

	if (t->len < sizeof(t->text))
		t->text[t->len++] = c;
}
"""


def with_print(options, root, forms):
    """The options, and print= for the root."""
    lines, done = [], False
    for line in options.splitlines():
        if line.split()[:1] == [root]:
            line, done = f"{line} print={forms}", True
        lines.append(line)
    return "\n".join(lines + ([] if done else [f"{root} root print={forms}"]))


def compare_print(tmp_path, gens, forms=("json", "line", "yaml", "edn")):
    """The printers of --direct: the text of ucddl_print_*() for the encoding of the structure, with the names of --names."""
    tmp_path.mkdir(exist_ok=True)
    includes, runs, cases, used, skipped = [], [], [], [], {}
    for i, g in enumerate(gens):
        prefix, root = f"d{i}", ucddl.c_name(g.root)
        c = ucddl.Compiler(g.cddl, with_print(options_of(g), g.root, ",".join(forms)), prefix)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                h, code = c.generate(prefix, direct=True, names=True)
        except SystemExit as e:
            skipped[str(e)] = skipped.get(str(e), 0) + 1
            continue
        (tmp_path / f"{prefix}.h").write_text(h)
        (tmp_path / f"{prefix}.c").write_text(code)
        includes.append(f'#include "{prefix}.h"')
        names = f"&{prefix}_{root}_names" if f" {prefix}_{root}_names" in h else "NULL"
        calls = {"json": f"ucddl_print_json(&p, {names}, put, &want)"}
        calls |= {f: f"ucddl_print_{f}(&p, {names}, ucddl_text_put_float, put, &want)" for f in forms if f != "json"}
        out = []
        mutate(c, g.root, "x", out)
        d = f"{prefix}_{root}"
        runs.append(PRINT_RUN % {"i": i, "d": d, "mutate": "\n".join("\t\t\t" + line for line in out),
                                 "forms": "".join(PRINT_FORM % {"call": calls[f], "d": d, "form": f,
                                                                "buf": "scratch, sizeof(scratch), " if f"{d}_{f}(const struct {d} *s, uint8_t *buf" in h else ""}
                                                  for f in forms)})
        cases.append(f"\t\tcase {i}: run{i}(i, buf, len); break;")
        used.append(i)
    print(f"printers: {len(used)} of {len(gens)}, skipped: {skipped}")
    (tmp_path / "main.c").write_text(MAIN % ("\n".join(includes) + '\n#include "ucddl-text.h"\n' + PRINT_TOP, "".join(runs), "\n".join(cases)))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    f"-I{CORE}", "-o", tmp_path / "x", *tmp_path.glob("*.c"), *CORE.glob("*.c")], check=True)
    lines = [f"{i} {gens[i].value(gens[i].values).hex()}\n" for i in used for _ in range(CASES)]
    (tmp_path / "input.txt").write_text("".join(lines))
    r = subprocess.run([tmp_path / "x"], input="".join(lines), capture_output=True, text=True)
    assert r.returncode == 0 and not r.stdout, f"{tmp_path}\n{r.stdout[:3000]}{r.stderr[-3000:]}"
    return len(used)


def test_print(tmp_path):
    gens = [g for g in (Gen(random.Random(SEED * 1000 + i)) for i in range(COUNT * 2)) if accepted(g)][:COUNT]
    assert compare_print(tmp_path, gens) > COUNT // 2


def test_print_real(tmp_path):
    compare_print(tmp_path, real())


TUPLE = """m = [x: t, y: r]
t = [n: int, 1* pw]
r = [a: e, 1* c]
e = &(p: 0, q: 1)
c = [u: int, ? v: tstr]
pw = tstr ;@ secret
"""


def test_print_tuple(tmp_path):
    """Items at fixed places then a list, [a: x, 1* y]: names by position, printed as an array."""
    values = [[[1, "a"], [1, [2, "x"], [3]]], [[-5, "a", "b"], [0, [4]]]]
    gens = schemas(TUPLE, "t.pw max=3\nr.c max=3", ["m"], lambda g, root: cbor2.dumps(g.r.choice(values)))
    assert compare_print(tmp_path, gens) == 1


def test_print_random(tmp_path):
    compare_print(tmp_path, random_schemas())


@pytest.mark.parametrize("options, direct, error", [
    ("m root", False, "--header: with --direct only"),
    ("m root print=json", True, "print: not with --header"),
])
def test_header_errors(options, direct, error):
    """--header: the header of the tables, which compare() also uses, does not declare the printers of print=."""
    with pytest.raises(SystemExit, match=error):
        ucddl.Compiler("m = {a: int}", options, "t").generate("t", direct=direct, header="h")
