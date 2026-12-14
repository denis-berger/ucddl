#!/usr/bin/env python3
# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Generates C structures and tables for ucddl, and names for ucddl-text, from a CDDL file.

    ucddl.py proto.cddl proto.options abc -I proto.h -o proto-msg

writes proto-msg.h and proto-msg.c, with the prefix abc_. With --names, also the names for the JSON. See ../README.md.

The options are in the options file or in the CDDL, as annotations (;@). The file wins.
"""
import argparse
import base64
import copy
import hashlib
import json
import math
import re
import struct
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import NamedTuple

from cddlparser import ast, parse
from cddlparser.errors import ParserError

# Version of the generated C, in its sha256: increase it when the output changes (tests/test_ucddl.py, test_format). Read by ucddl.cmake.
FORMAT = 5

# Types written with their first byte
MAJORS = {"0": "uint", "1": "-2147483648..-1", "2": "bytes", "3": "text", "7.20": "false", "7.21": "true", "7.22": "null", "7.23": "undefined",
          "7.25": "float16", "7.26": "float32", "7.27": "float64"}
SYNTAX = "regexp", "pcre", "abnf", "abnfb"       # not checked
LINE = "// " + "-" * 77
FLAGS = {"root", "strict", "use", "raw", "skip", "inline", "cstr", "ptr", "secret", "soft", "append", "stream", "limits"}
VALUES = {"root", "bits", "name", "max", "type", "default", "json", "div", "print"}
OF_RULE = {"root", "strict", "name", "type", "div", "secret", "print", "limits"}
OF_ROOT = OF_RULE | {"raw", "inline", "cstr", "ptr", "bits", "max"}     # if it is not a structure
OF_JSON = {"json", "div", "secret"}
STORAGE = {"use", "raw", "skip", "inline", "cstr", "ptr", "bits", "append", "stream"}    # one of them in the file replaces that of the CDDL
TYPES = {"u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64"}
RULE = r"([\w$@-]+)\s*(?:<[^>]*>\s*)?/{0,2}=(?!>)"
CBOR_TYPES = {"UINT": "UCBOR_UINT", "MASK": "UCBOR_UINT", "BSTR": "UCBOR_BSTR", "BYTES": "UCBOR_BSTR", "TSTR": "UCBOR_TSTR",
              "FLOAT": "UCBOR_FLOAT", "HALF": "UCBOR_FLOAT", "BOOL": "UCBOR_BOOL", "LIST": "UCBOR_ARRAY", "BITS": "UCBOR_ARRAY", "PAIRS": "UCBOR_MAP"}
INT32 = -2**31, 2**31 - 1
INT64 = -2**63, 2**63 - 1
SIMPLE = {"false": b"\xf4", "null": b"\xf6", "nil": b"\xf6", "undefined": b"\xf7"}
FLOATS = "float16", "float32", "float64", "float16-32", "float32-64", "float"
MAJOR = ["UCBOR_UINT", "UCBOR_NINT", "UCBOR_BSTR", "UCBOR_TSTR"]
# Of the standard prelude, added if the CDDL uses them
PRELUDE = {"tdate": "#6.0(tstr)", "time": "#6.1(number)", "encoded-cbor": "#6.24(bstr)", "uri": "#6.32(tstr)", "b64url": "#6.33(tstr)",
           "b64legacy": "#6.34(tstr)", "regexp": "#6.35(tstr)", "mime-message": "#6.36(tstr)", "biguint": "#6.2(bstr)",
           "bignint": "#6.3(bstr)", "nint": "-2147483648..-1", "bigint": "biguint / bignint", "integer": "int / bigint",
           "unsigned": "uint / biguint", "eb64url": "#6.21(any)", "eb64legacy": "#6.22(any)", "eb16": "#6.23(any)", "cbor-any": "#6.55799(any)"}
# The mantissa is an integer there: without those of more than 64 bits
PRELUDE |= {name: f"#6.{tag}([{exponent}: int, m: {INT64[0]}..{INT64[1]}])" for name, tag, exponent in (("decfrac", 4, "e10"), ("bigfloat", 5, "e2"))}
# Typed arrays of RFC 8746. C type of those that max= copies: little endian, or bytes
TYPED = {64: "uint8_t", 68: "uint8_t", 69: "uint16_t", 70: "uint32_t", 71: "uint64_t", 72: "int8_t", 77: "int16_t", 78: "int32_t", 79: "int64_t",
         85: "float", 86: "double"}
PRELUDE |= {f"ta-{name}": f"#6.{tag}(bstr)" for tag, name in enumerate(
    """uint8 uint16be uint32be uint64be uint8-clamped uint16le uint32le uint64le sint8 sint16be sint32be sint64be - sint16le sint32le sint64le
    float16be float32be float64be float128be float16le float32le float64le float128le""".split(), 64) if name != "-"}
KEYWORDS = set("""auto bool break case char const continue default do double else enum extern false float for goto if inline int
    long register restrict return short signed sizeof static struct switch true typedef union unsigned void volatile
    while""".split())


def stop(where, why):
    raise SystemExit(f"{where}: {why}")


def c_name(name):
    return re.sub(r"\W", "_", name.lstrip("$"))


def field_name(key):
    """Name of the field of a key: its label for &(label: 1), which can differ from the name of the constant."""
    return getattr(key.type, "label", key.type.name)


def is_number(node):
    return isinstance(node, ast.Value) and node.type == "number" and re.fullmatch("-?[0-9]+", node.value) is not None


def is_float(node):
    return isinstance(node, ast.Value) and node.type == "number" and re.fullmatch(r"-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?", node.value) \
        and not is_number(node)


def float_bits(v, size):
    """Nearest float of this size."""
    try:
        return struct.pack({2: ">e", 4: ">f", 8: ">d"}[size], v)
    except OverflowError:
        return None


def float_order(v, size):
    """As in_limits() of ucbor-float.c: integers in the order of the floats."""
    n = int.from_bytes(float_bits(v, size), "big", signed=True)
    return n if n >= 0 else n ^ (1 << 8 * size - 1) - 1


def is_null(node):
    return isinstance(node, ast.Typename) and node.name in ("null", "nil")


def head(major, n):
    """First bytes of a CBOR item."""
    for size, info in (1, 24), (2, 25), (4, 26), (8, 27):
        if n < 24:
            return bytes([major << 5 | n])
        if n < 1 << 8 * size:
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise ValueError


def int_key(data):
    """The integer that the CBOR item data is, or None."""
    major, info = data[0] >> 5, data[0] & 31
    if major > 1 or info > 27:
        return None
    n = 0 if info < 24 else 1 << info - 24
    if len(data) != 1 + n:
        return None
    v = int.from_bytes(data[1:], "big") if n else info
    return v if major == 0 else -1 - v


def literal(node):
    """CBOR of a fixed value, or None."""
    if is_number(node):
        n = int(node.value)
        return (head(0, n) if n >= 0 else head(1, -1 - n)) if -2**64 <= n < 2**64 else None
    if is_float(node):
        v = float(node.value)
        # The smallest size that keeps the value
        return next(bytes([first]) + b for first, size, f in ((0xf9, 2, ">e"), (0xfa, 4, ">f"), (0xfb, 8, ">d"))
                    if (b := float_bits(v, size)) and struct.unpack(f, b)[0] == v)
    if isinstance(node, ast.Value) and node.type in ("text", "hex"):
        data = text_of(node).encode() if node.type == "text" else bytes.fromhex(node.value)
        return head(3 if node.type == "text" else 2, len(data)) + data
    return SIMPLE.get(node.name) if isinstance(node, ast.Typename) else None


def text_of(node):
    return re.sub(r"\\(.)", r"\1", node.value)


def key_name(text):
    """Name of the field, from a key that is a text."""
    name = re.sub(r"[^\w-]+", "-", text, flags=re.ASCII).strip("-")
    return name if re.match("[A-Za-z_]", name) else f"k{name}"


def c_text(data):
    """Bytes in a C string."""
    return "".join(chr(b) if 32 <= b < 127 and b not in b'"\\?' else f"\\{b:03o}" for b in data)


def strip(text):
    """Without comments nor spaces, with annotations and strings as they are. ucddl.cmake does the same."""
    # A string, a word or a lone quote, then what does not count. The point: for what does not count at the start
    return re.sub(r'''("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|[^;"' \t\r\n]+|["'])(;([^@;\n][^;\n]*)?|[ \t\r\n]+)*''', r"\1 ", "." + text, flags=re.DOTALL)


def digest(cddl, options):
    """Also of FORMAT: another version can generate other tables. Not of the text of this program, so that a change without effect
    does not change the generated files."""
    options = re.sub(r"[ \t\r\n]+", " ", re.sub(r"#[^\n]*", "", options))
    return hashlib.sha256((strip(cddl) + options + f"format {FORMAT}").encode()).hexdigest()


def words(text):
    return dict(w.partition("=")[::2] for w in text.split())


def children(node):
    for key, child in vars(node).items():
        if key != "parentNode":
            yield from (x for x in (child if isinstance(child, list) else [child]) if isinstance(x, ast.CDDLNode))


def number(m):
    if m[1]:
        return "*"
    return str(int(m[2], 0)) if m[2] else m[0]


def read(cddl):
    """Rules, without the links to the parents: a deep copy would follow them."""
    # cddlparser 0.6.0 reads 0*5 as a value and an occurrence, and 0x1f as 0x1. Not in the texts nor in the comments.
    cddl = re.sub(r'''"(?:\\.|[^"\\])*"|;[^\n]*|(?<![\w.*-])(0\*)|(?<!\w)(0x[0-9a-fA-F]+|0b[01]+)''', number, cddl)
    try:
        rules = parse(cddl).rules
    except ParserError as e:
        raise SystemExit(str(e)) from None
    todo = list(rules)
    while todo:
        node = todo.pop()
        node.parentNode = None
        todo += children(node)
    return rules


def single(type_):
    while isinstance(type_, ast.Type) and len(type_.types) == 1:
        type_ = type_.types[0]
    return None if isinstance(type_, ast.Type) else type_


def occurrence(o):
    # Not n and m: cddlparser 0.6.0 gives the same ones for ? and *
    return "".join(k.literal or k.type.value for k in o.tokens) if o else ""


def is_group(t):
    return type(t) is ast.Group


def parentheses(t):
    """Type of (type), or None."""
    if is_group(t) and len(t.groupChoices) == 1 and len(entries := t.groupChoices[0].groupEntries) == 1 and not entries[0].key and not entries[0].occurrence:
        return entries[0].type
    return None


def is_struct(t):
    return isinstance(t, (ast.Map, ast.Array))


def repeated(t):
    """Entry of an array or map that only repeats one entry, or None."""
    if is_struct(t) and len(t.groupChoices) == 1 and not hasattr(t, "bare"):
        entries = t.groupChoices[0].groupEntries
        if len(entries) == 1 and occurrence(entries[0].occurrence) not in ("", "?"):
            return entries[0] if bool(entries[0].key) == isinstance(t, ast.Map) else None
    return None


class Rules:
    """Rules of a CDDL file, written with fewer constructs:
    - /= and //= are added to the first definition;
    - each use of a generic rule is a rule;
    - groups are replaced by their entries, except the choices of an array;
    - &(a: 0, b: 1) is a choice of constants;
    - .feature is followed, .within is not needed, .cat, .det and .plus are calculated;
    - bstr .cborseq [x] is bstr .cbor of an array without its header;
    - { a // b } and { c, (a // b) } are choices between structures;
    - in a map, * (a // b) is two optional groups;
    - in an array, a group that is repeated or chosen is an array with the attribute bare: it has no header;
    - inline structures and choices are rules, whose name is the one of the rule and of the field;
    - each entry has a name.
    """
    def __init__(self, cddl, without=(), roots=()):
        self.rules, self.generic = {}, {}
        self.bares, self.rule = {}, None        # group: rule of its bare array. Rule of the entries
        self.without, self.features = without, set()    # .feature: not supported, all
        self.made = {}          # uses of the generic rules: text, rule
        self.depth = 0
        self.alias = {}         # rule or field: those that were made from it, which have the same options
        self.whole = {}         # field of a structure that became several ones: same
        for r in read(cddl):
            self.text_keys(r)
            self.add(r)
        used = [strip(cddl)]
        for text in used:
            for name in PRELUDE:
                if name not in self.rules and re.search(rf"(?<![\w-]){name}(?![\w-])", text):
                    self.add(read(f"{name} = {PRELUDE[name]}\n")[0])
                    used.append(PRELUDE[name])
        for name in list(self.rules):
            self.expand(self.rules[name])
        for r in self.rules.values():
            self.simplify(r)
        self.remove_features()
        for name in list(self.rules):
            self.controls(self.rules[name], name)
        for name in list(self.rules):
            self.replace_made(self.rules[name])
        for r in self.rules.values():
            self.nulls(r.type)
        for name in roots:
            self.root_group(name)
        for name, r in self.rules.items():
            self.split(r, name)
        for name, r in self.all().items():
            self.rule = name
            for t in self.structs(r.type):
                self.entries(t)
        self.literals = {n: literal(t) for n, r in self.rules.items() if isinstance(t := single(r.type), ast.Value) and not is_float(t) and literal(t)}
        self.consts = {n: int(t.value, 0) for n, r in self.rules.items() if (t := single(r.type)) and is_number(t)}
        for name in list(self.rules):
            self.inline_rule(name)
        own = {f"{rule}.{field_name(e.key)}" for rule, r in self.rules.items() if is_struct(single(r.type)) for e in self.fields(r.type)}
        for rule, r in self.rules.items():
            for e in self.fields(r.type):
                name = field_name(e.key)
                for owner, alias in (getattr(e, "owner", None), self.alias), (getattr(e, "whole", None), self.whole):
                    if owner and (alias is self.alias or f"{owner}.{name}" not in own):      # a: x, * (a: y)
                        alias.setdefault(f"{owner}.{name}", []).append(f"{rule}.{name}")

    def all(self):
        return self.rules | self.generic

    @staticmethod
    def node(text):
        """Type with this text."""
        t = read(f"x = {text}\n")[0].type
        return t.type if isinstance(t, ast.GroupEntry) else t

    @staticmethod
    def fields(type_):
        """Entries with a name, of a structure or of a group."""
        t = single(type_)
        if isinstance(t, ast.Group) and not repeated(t):
            return [e for g in t.groupChoices for e in g.groupEntries if e.key and isinstance(e.key.type, ast.Typename)]
        return []

    def group_of(self, x):
        """(x)"""
        group = self.node("(b: uint)")
        entry = single(group).groupChoices[0].groupEntries[0]
        if not isinstance(x, ast.GroupEntry):
            entry.key, entry.type, x = None, x, entry
        single(group).groupChoices[0].groupEntries = [x]
        return group

    def add(self, r):
        name, t = r.name.name, r.type
        if isinstance(t, ast.GroupEntry):
            if t.key or t.occurrence:           # a = b: uint
                t = self.group_of(t)
            else:
                t = t.type
        if is_group(g := single(t)) and len(g.groupChoices) == 1 and len(g.groupChoices[0].groupEntries) == 1:
            e = g.groupChoices[0].groupEntries[0]
            if not e.key and not e.occurrence:  # a = (b / c)
                t = e.type
        added = r.assign.literal == "//=" or r.assign.type.name == "GCHOICEALT"
        if added and not is_group(single(t)):       # (b)
            t = self.group_of(t)
        r.type = t
        rules = self.generic if r.name.parameters else self.rules
        if (old := rules.get(name)) is None:
            rules[name] = r
        elif r.assign.literal == "/=" or r.assign.type.name == "TCHOICEALT":
            old.type = copy.copy(old.type)
            old.type.types = [*old.type.types, *t.types]
        elif added:
            if not is_group(single(old.type)):
                old.type = self.group_of(old.type)
            single(old.type).groupChoices += single(t).groupChoices
        else:
            stop(name, "second definition")

    def text_keys(self, node):
        """"a b": x and "a b" => x have the name a-b, and the attribute text."""
        if isinstance(node, ast.Memberkey) and isinstance(node.type, ast.Value) and node.type.type == "text":
            name = single(self.node("x"))
            name.name, node.text = key_name(text_of(node.type)), text_of(node.type)
            node.type = name
        for x in children(node):
            self.text_keys(x)

    # ---- Generic rules ----

    def expand(self, node, values=None):
        """Replaces the parameters by their values, and what uses a generic rule by a new rule."""
        if isinstance(node, ast.Memberkey) and (node.hasColon or hasattr(node, "text")):
            return              # a name, not a type
        for key, child in list(vars(node).items()):
            if key == "parentNode" or (isinstance(node, ast.Rule) and key == "name"):
                continue
            if isinstance(child, list):
                setattr(node, key, [self.expand_one(x, values) for x in child])
            else:
                setattr(node, key, self.expand_one(child, values))

    def expand_one(self, node, values):
        if not isinstance(node, ast.CDDLNode):
            return node
        if isinstance(node, ast.Typename):
            if values and node.name in values:
                return copy.deepcopy(values[node.name])
            if isinstance(node.parameters, ast.GenericArguments):
                args = [self.expand_one(a, values) for a in node.parameters.parameters]
                return self.instance(node.name, args)
        self.expand(node, values)
        return node

    def instance(self, name, args):
        if name not in self.generic:
            stop(name, "unknown generic rule")
        rule = self.generic[name]
        params = [p.name for p in rule.name.parameters.parameters]
        if len(params) != len(args):
            stop(name, f"{len(params)} parameters")
        texts = [" ".join(a.serialize().strip(", \n\t").split()) for a in args]
        if (new := self.made.get((name, *texts))) is None:
            new = base = "-".join([name, *(re.sub(r"\W+", "-", x).strip("-") for x in texts)])
            while new in self.rules:        # [a] and a
                new = f"{base}-{len(self.made)}"
            self.made[name, *texts] = new
            self.rules[new] = r = copy.deepcopy(rule)
            self.depth += 1
            if self.depth > 20:
                stop(name, "generic rule without end")
            self.expand(r, dict(zip(params, args)))
            self.depth -= 1
            self.alias.setdefault(name, []).append(new)
            for e in self.fields(r.type):
                self.alias.setdefault(f"{name}.{field_name(e.key)}", []).append(f"{new}.{field_name(e.key)}")
        node = single(self.node(new))
        node.made = True
        return node

    # ---- Controls ----

    def simplify(self, node):
        for x in children(node):
            self.simplify(x)
        if isinstance(node, ast.Group) and not node.groupChoices:       # {}
            node.groupChoices = single(self.node("[x: uint]")).groupChoices
            node.groupChoices[0].groupEntries = []
        for key, child in list(vars(node).items()):
            if key != "parentNode":
                setattr(node, key, [self.simple(x) for x in child] if isinstance(child, list) else self.simple(child))

    def simple(self, x):
        if isinstance(x, ast.Value) and x.type in ("bytes", "base64"):
            data = re.sub(r"\\(.)", r"\1", x.value).encode() if x.type == "bytes" else base64.urlsafe_b64decode(
                (v := re.sub(r"\s", "", x.value).rstrip("=").replace("+", "-").replace("/", "_")) + "=" * (-len(v) % 4))
            return self.value(x, "hex", data.hex())
        if isinstance(x, ast.Tag) and not x.typePart:
            part = x.numericPart.literal if x.numericPart else ""
            if part in MAJORS:
                return single(self.node(MAJORS[part]))
            if not part:
                return single(self.node("any"))
            if part[:2] == "6.":
                x.typePart = self.node("any")
        if isinstance(x, ast.Operator) and x.name.literal in ("cat", "det", "plus"):
            return self.calculate(x.name.literal, self.fixed(x.type), self.fixed(x.controller)) or x
        if isinstance(x, ast.Operator) and x.name.literal == "cborseq":
            t, name = single(x.controller), None
            while isinstance(t, ast.Typename) and t.name in self.rules:
                name, t = t.name, single(self.rules[t.name].type)
            if isinstance(t, ast.Array):
                t = copy.deepcopy(t)
                self.simplify(t)
                t.bare = t.alone = True
                for g in t.groupChoices if name else []:
                    for e in g.groupEntries:
                        e.owner = name
                x.name, x.controller = copy.copy(x.name), self.node("[x: uint] / uint")
                x.name.literal, x.controller.types = "cbor", [t]
        return x

    @staticmethod
    def value(node, type_, text):
        node = copy.copy(node)
        node.type, node.value = type_, text
        return node

    def fixed(self, node, seen=()):
        """Its value, through the rules, or None."""
        t = single(node)
        while (inner := parentheses(t)) is not None:
            t = single(inner)
        if isinstance(t, ast.Typename) and t.name in self.rules and t.name not in seen:
            return self.fixed(self.rules[t.name].type, (*seen, t.name))
        t = self.simple(t)
        return t if isinstance(t, ast.Value) else None

    def calculate(self, op, a, b):
        if a is None or b is None:
            return None
        if op == "plus":
            if not is_number(a) and not is_float(a) or not is_number(b) and (not is_float(b) or is_number(a)):
                return None
            return self.value(a, "number", str(int(a.value) + int(b.value) if is_number(a) else float(a.value) + float(b.value)))
        if {a.type, b.type} - {"text", "hex"}:
            return None
        data = [text_of(x).encode() if x.type == "text" else bytes.fromhex(x.value) for x in (a, b)]
        if op == "det":         # each one without the spaces that all its lines have
            for i, x in enumerate(data):
                lines = x.split(b"\n")
                spaces = min((len(y) - len(y.lstrip(b" ")) for y in lines if y.strip()), default=0)
                data[i] = b"\n".join(y[spaces:] for y in lines)
        data = b"".join(data)
        return self.value(a, a.type, data.hex() if a.type == "hex" else re.sub(r'(["\\])', r"\\\1", data.decode()))

    def remove_features(self):
        """x .feature "a" is x, or nothing can have this type."""
        todo = list(self.rules.values())
        while todo:
            node = todo.pop()
            if isinstance(node, ast.Operator) and node.name.literal == "feature":
                self.features.add(self.feature(node))
            todo += children(node)
        if self.features:
            kept = {n: r for n, r in self.rules.items() if not self.never(r.type)}
            for r in kept.values():
                self.prune(r)
            self.rules = kept

    @staticmethod
    def feature(node):
        """Its name, also of ["name", detail]."""
        t = single(node.controller)
        if isinstance(t, ast.Array):
            t = single(t.groupChoices[0].groupEntries[0].type)
        return text_of(t) if isinstance(t, ast.Value) else ""

    def never(self, node, seen=()):
        """Only possible with a feature that is not supported."""
        never = lambda x: self.never(x, seen)           # noqa: E731
        if isinstance(node, ast.Type):
            return bool(node.types) and all(map(never, node.types))
        if isinstance(node, ast.Operator):
            op = node.name.literal
            return op == "feature" and self.feature(node) in self.without or never(node.type) or op in ("cbor", "and", "within") and never(node.controller)
        if isinstance(node, ast.Typename):
            return node.name in self.rules and node.name not in seen and self.never(self.rules[node.name].type, (*seen, node.name))
        if isinstance(node, ast.Tag):
            return bool(node.typePart) and never(node.typePart)
        if isinstance(node, ast.Group):
            return all(any(occurrence(e.occurrence) not in ("?", "*") and never(e) for e in g.groupEntries) for g in node.groupChoices)
        if isinstance(node, ast.GroupEntry):
            return never(node.type) or bool(node.key) and not node.key.hasColon and never(node.key.type)
        return False

    def prune(self, node):
        for key, child in list(vars(node).items()):
            if key == "parentNode":
                continue
            if isinstance(child, list):
                if key == "groupChoices":
                    child = [g for g in child if not any(occurrence(e.occurrence) not in ("?", "*") and self.never(e) for e in g.groupEntries)]
                elif key in ("types", "groupEntries"):
                    child = [x for x in child if not self.never(x)]
                setattr(node, key, [self.supported(x) for x in child])
            else:
                setattr(node, key, self.supported(child))
        for x in children(node):
            self.prune(x)

    @staticmethod
    def supported(node):
        while isinstance(node, ast.Operator) and node.name.literal == "feature":
            node = node.type
        return node

    def controls(self, node, rule):
        for key, child in list(vars(node).items()):
            if key == "parentNode":
                continue
            for x in child if isinstance(child, list) else [child]:
                if isinstance(x, ast.CDDLNode):
                    self.controls(x, rule)
            if isinstance(child, list):
                setattr(node, key, [y for x in child for y in self.control(x, rule, isinstance(node, ast.Type))])
            elif isinstance(child, ast.CDDLNode):
                setattr(node, key, self.control(child, rule, False)[0])

    def control(self, node, rule, several):
        if isinstance(node, ast.Operator) and node.name.literal == "within":
            return [node.type]
        if isinstance(node, ast.Operator) and node.name.literal == "and" and (e := repeated(single(self.bare(node.controller)))) and e.key \
                and occurrence(e.occurrence) in ("+", "1*") and all(getattr(single(x), "name", None) == "any" for x in (e.key.type, e.type)):
            return [self.not_empty(node.type, rule)]
        if isinstance(node, ast.ChoiceFrom):
            names = [x for e in self.labels(node.type if hasattr(node, "type") else next(children(node)), rule) for x in [self.label(e, rule)]]
            if several or len(names) == 1:
                return names
            name, i = f"{rule}-values", 0
            while name in self.rules:
                name, i = f"{rule}-values{i + 1}", i + 1
            self.rules[name] = r = read(f"{name} = uint\n")[0]
            r.type = self.node("x / y")
            r.type.types = names
            return [single(self.node(name))]
        return [node]

    @staticmethod
    def bare(type_):
        while (inner := parentheses(single(type_))) is not None:
            type_ = inner
        return type_

    def not_empty(self, type_, rule):
        """Map with at least one entry."""
        t, name = single(self.bare(type_)), None
        while isinstance(t, ast.Typename) and t.name in self.rules and t.name != name:
            name, t = t.name, single(self.bare(self.rules[t.name].type))
        if not isinstance(t, ast.Map):
            stop(rule, ".and: at least one entry is only for a map")
        t = copy.deepcopy(t)
        t.some = True
        for g in t.groupChoices if name else []:
            for e in g.groupEntries:
                e.owner = name
        return t

    def labels(self, t, rule):
        """Entries of the group of &."""
        t = single(t)
        if isinstance(t, ast.Typename) and t.name in self.rules:
            t = single(self.rules[t.name].type)
        if not is_group(t):
            stop(rule, "& is only for a group")
        for g in t.groupChoices:
            for e in g.groupEntries:
                if e.key or not isinstance(x := single(e.type), ast.Typename) or not self.is_choice(x.name):
                    yield e
                else:
                    yield from self.labels(x, rule)

    def label(self, e, rule):
        """Constant with the name of the entry. Another rule can have this name."""
        if not e.key or not isinstance(e.key.type, ast.Typename):
            return single(e.type)
        name = label = e.key.type.name
        if name in self.rules and literal(single(self.rules[name].type)) != literal(single(e.type)):
            name = f"{rule}-{label}"
        if name not in self.rules:
            self.rules[name] = read(f"{name} = 0\n")[0]
            self.rules[name].type = copy.deepcopy(e.type)
        self.alias.setdefault(f"{rule}.{label}", []).append(name)
        node = single(self.node(name))
        node.label = label
        return node

    def replace_made(self, node):
        """A use of a generic rule that is only a value, a name or a map with at least one entry."""
        for key, child in list(vars(node).items()):
            if key == "parentNode":
                continue
            if isinstance(child, list):
                setattr(node, key, [self.made_type(x) for x in child])
            else:
                setattr(node, key, self.made_type(child))
        for x in children(node):
            self.replace_made(x)

    def made_type(self, node):
        while isinstance(node, ast.Typename) and hasattr(node, "made") and \
                (isinstance(t := single(self.rules[node.name].type), (ast.Value, ast.Typename)) or hasattr(t, "some")):
            node = copy.deepcopy(t)
        return node

    # ---- Choices inside a structure ----

    def split(self, node, rule=None):
        for key, child in list(vars(node).items()):
            if key == "parentNode" or (isinstance(node, ast.Rule) and key == "name"):
                continue
            if isinstance(child, list):
                setattr(node, key, [y for x in child for y in (self.variants(x, rule) if isinstance(node, ast.Type) else [x])])
            elif len(new := self.variants(child, rule)) > 1:
                setattr(node, key, self.node("x / y"))
                getattr(node, key).types = new
        for x in children(node):
            self.split(x, rule if x is getattr(node, "type", None) and isinstance(node, ast.Rule) or
                       rule and isinstance(node, ast.Type) and len(node.types) == 1 else None)

    def variants(self, t, rule):
        """Structures without a choice between groups. rule: the one that only has this structure."""
        if not is_struct(t):
            return [t]
        todo, done = [list(g.groupEntries) for g in t.groupChoices], []
        while todo:
            entries = todo.pop(0)
            for i, e in enumerate(entries):
                # (0, a) // (1, b) in an array: form SELECT
                if isinstance(t, ast.Map) and not e.key and occurrence(e.occurrence) in ("", "?") and (found := self.choices_in(self.resolved(e))):
                    name, choices = found
                    if e.occurrence:
                        choices = [*choices, []]
                    for new in reversed(choices):
                        new = [copy.copy(x) for x in new]
                        for x in new:
                            x.owner = getattr(x, "owner", None) or name
                        todo.insert(0, entries[:i] + new + entries[i + 1:])
                    break
            else:
                done.append(entries)
            if len(todo) + len(done) > 32:
                stop(rule or "choice", "more than 32 alternatives")
        if len(done) == 1 and len(t.groupChoices) == 1:
            return [t]
        result = []
        for entries in done:
            new, group = copy.copy(t), copy.copy(t.groupChoices[0])
            group.groupEntries = [copy.copy(e) for e in entries]
            for e in group.groupEntries:
                e.whole = rule
            new.groupChoices = [group]
            result.append(new)
        return result

    def choices_in(self, e, seen=()):
        """As group_choices(), also for a group that has one inside."""
        if found := self.group_choices(e):
            return found
        name, entries = self.group(single(e.type)) or (None, [])
        if name is None or name not in seen:
            seen = (*seen, name)
            if any(not x.key and occurrence(x.occurrence) in ("", "?") and self.choices_in(self.resolved(x), seen) for x in entries):
                return name, [entries]
        return None

    def group_choices(self, e):
        t, name = single(e.type), None
        if isinstance(t, ast.Typename) and t.name in self.rules and not t.unwrapped:
            name, t = t.name, single(self.rules[t.name].type)
        return (name, [g.groupEntries for g in t.groupChoices]) if is_group(t) and len(t.groupChoices) > 1 else None

    # ---- Groups and names ----

    def structs(self, node):
        if isinstance(node, ast.Group):
            yield node
        for x in children(node):
            yield from self.structs(x)

    def group(self, t):
        """(name, entries) of a group that is not a choice, or of ~structure."""
        name = None
        if isinstance(t, ast.Typename):
            if t.name.startswith("$$") and t.name not in self.rules:
                return None, []
            if t.name not in self.rules:
                return None
            name, unwrapped, t = t.name, t.unwrapped, single(self.rules[t.name].type)
            if not (is_struct(t) if unwrapped else is_group(t)):
                return None
        elif not is_group(t):
            return None
        return (name, t.groupChoices[0].groupEntries) if len(t.groupChoices) == 1 else None

    def resolved(self, e):
        """a = (b) and a = b: a is also a group."""
        t, seen = single(e.type), set()
        while isinstance(t, ast.Typename) and t.name in self.rules and t.name not in seen:
            seen.add(t.name)
            t2 = single(self.rules[t.name].type)
            if is_group(t2):
                e = copy.copy(e)
                e.type = t
                break
            t = t2
        return e

    def several(self, e, seen=()):
        """(name, entries) of each group of * (a // b)."""
        t, name = single(self.resolved(e).type), None
        if isinstance(t, ast.Typename) and t.name in self.rules:
            name, t = t.name, single(self.rules[t.name].type)
        if not is_group(t) or name in seen:
            return None
        result = []
        for g in t.groupChoices:
            x = g.groupEntries[0] if len(g.groupEntries) == 1 else None
            result += x and not x.key and self.several(x, (*seen, name) if name else seen) or [(name, g.groupEntries)]
        return result

    # ---- Repeated groups of an array ----

    def root_group(self, name):
        """A group that is a root: an array without its header. The others use a copy of the group."""
        if name not in self.rules:
            return
        while (inner := parentheses(single(self.rules[name].type))) is not None:        # (a) .within b
            self.rules[name].type = inner
        entry = single(self.group_of(self.rules[name].type)).groupChoices[0].groupEntries[0]
        if isinstance(single(self.rules[name].type), ast.Typename) and self.several(entry):         # m = g
            self.rules[name].type = self.bare_array([entry])
            return
        if not is_group(g := single(self.rules[name].type)) or self.selectable([c.groupEntries for c in g.groupChoices]) \
                or any(e.key and not e.key.hasColon for c in g.groupChoices for e in c.groupEntries):
            return
        group = f"{name}-group"
        while group in self.rules:
            group += "-"
        for r in self.rules.values():
            self.rename(r.type, name, group)
        self.rules[group] = copy.copy(self.rules[name])
        self.rules[name] = r = copy.copy(self.rules[name])
        r.type = self.bare_array([])
        r.type.types[0].groupChoices = copy.deepcopy(g.groupChoices)
        for c in g.groupChoices:
            for e in c.groupEntries:
                e.owner = name

    def nulls(self, node):
        """x / nothing, with nothing = null"""
        if isinstance(node, ast.Type) and len(node.types) > 1:
            node.types = [single(self.node("null")) if self.is_nothing(x) else x for x in node.types]
        for x in children(node):
            self.nulls(x)

    def is_nothing(self, t):
        seen = set()
        while isinstance(t, ast.Typename) and t.name in self.rules and t.name not in seen:
            seen.add(t.name)
            t = single(self.rules[t.name].type)
        return bool(seen) and is_null(t)

    def rename(self, node, name, new):
        if isinstance(node, ast.Memberkey) and (node.hasColon or hasattr(node, "text")):
            return
        if isinstance(node, ast.Typename) and node.name == name:
            node.name = new
        for x in children(node):
            self.rename(x, name, new)

    def bare_array(self, entries):
        type_ = self.node("[x: uint] / uint")
        t = type_.types[0]
        type_.types, t.bare, t.groupChoices[0].groupEntries = [t], True, entries
        return type_

    @staticmethod
    def unwrap(entries):
        """((a, b))"""
        while len(entries) == 1 and not entries[0].key and not entries[0].occurrence and is_group(g := single(entries[0].type)) and len(g.groupChoices) == 1:
            entries = g.groupChoices[0].groupEntries
        return entries

    def selectable(self, groups):
        """(0, a) // (1, b): form SELECT."""
        def number(type_):
            t = single(type_)
            if isinstance(t, ast.Typename) and t.name in self.rules:
                t = single(self.rules[t.name].type)
            return int(t.value) if is_number(t) else -1
        groups = [self.unwrap(g) for g in groups]
        return len(groups) > 1 and all(len(g) == 2 and not g[0].occurrence and not g[1].occurrence and 0 <= number(g[0].type) < 255 for g in groups)

    def group_item(self, e):
        """(type of the group of an entry, is it a group?), None if it is not one."""
        if not (groups := self.several(e)):
            return None
        flat = [list(self.flat(g, False)) for _, g in groups]
        types = [self.bare_type(name, entries) for (name, _), entries in zip(groups, flat)]
        if len(types) == 1:
            return types[0]
        if self.selectable(flat):
            t = single(self.resolved(e).type)
            if isinstance(t, ast.Typename) and {name for name, _ in groups} <= {t.name, None} and self.selectable([g for _, g in groups]):
                return t, True
            group = self.node("(x, y // x, y)")
            choices = single(group).groupChoices
            single(group).groupChoices = [copy.copy(choices[0]) for _ in flat]
            for c, entries in zip(single(group).groupChoices, flat):
                c.groupEntries = [copy.copy(x) for x in entries]
            return group, True
        type_ = self.node("x / y")
        type_.types = [single(t) or t for t, _ in types]
        return type_, any(bare for _, bare in types)

    def bare_type(self, name, entries):
        if len(entries) == 1 and not entries[0].occurrence:
            return entries[0].type, False
        if not name or len(single(self.rules[name].type).groupChoices) > 1:
            name = None
        elif name in self.bares:
            return single(self.node(self.bares[name])), True
        type_ = self.bare_array([copy.deepcopy(e) for e in entries])
        for e in single(type_).groupChoices[0].groupEntries:
            if name:
                e.owner = getattr(e, "owner", None) or name
            else:
                e.whole = getattr(e, "whole", None) or self.rule
        if name:
            self.bares[name] = new = f"{name}-entry"
            if new in self.rules:
                stop(new, "also the name of the items of a group")
            self.rules[new] = r = read(f"{new} = uint\n")[0]
            r.type = type_
        for t in self.structs(type_):
            self.entries(t)
        return (single(self.node(new)) if name else type_), True

    def repeat_group(self, e):
        if found := self.group_item(e):
            e.type = found[0]
            if found[1]:
                e.bare = True

    def flat(self, entries, is_map, seen=()):
        for e in entries:
            maybe = occurrence(e.occurrence) == "?"
            if not e.key and isinstance(t := single(e.type), ast.Typename) and t.name.startswith("$$") and t.name not in self.rules:
                continue
            if is_map and not e.key and occurrence(e.occurrence) in ("*", "+", "0*", "1*") and (groups := self.several(e)):
                # A key is only once in a map: each group is there or not
                one = single(self.node("[? x: uint]")).groupChoices[0].groupEntries[0].occurrence
                for name, inner in groups:
                    if name in seen:
                        stop(name, "recursive group")
                    found = [copy.copy(x) for x in self.flat(inner, is_map, (*seen, name) if name else seen)]
                    if len(found) == 1 and found[0].key and not found[0].occurrence and not self.is_fixed(found[0].key):
                        found[0].occurrence = e.occurrence          # * (tstr => x)
                    self.together(None, [x for x in found if not self.is_other(x)], one, is_map)
                    for x in found:
                        x.owner = getattr(x, "owner", None) or name or getattr(e, "owner", None)
                        x.whole = getattr(e, "whole", None)
                        yield x
                continue
            if not e.key and (maybe or not e.occurrence):
                e = self.resolved(e)
            group = None if e.key or e.occurrence and not maybe else self.group(single(e.type))
            if group is None:
                yield e
            elif group[0] in seen:
                stop(group[0], "recursive group")
            else:
                found = [copy.copy(x) for x in self.flat(group[1], is_map, (*seen, group[0]) if group[0] else seen)]
                if maybe:
                    self.together(group[0], found, e.occurrence, is_map)
                for x in found:
                    x.owner = getattr(x, "owner", None) or group[0] or getattr(e, "owner", None)
                    x.whole = getattr(e, "whole", None)
                    yield x

    @staticmethod
    def together(name, entries, maybe, is_map):
        """? (a, b): attribute together, the same object for both. inside: optional, but only if they are present. In a map, guard: this object."""
        for x in entries:
            if len(entries) == 1 and occurrence(x.occurrence) not in ("", "?") and x.occurrence.n < 2:
                x.occurrence, high = single(Rules.node("[* x]")).groupChoices[0].groupEntries[0].occurrence, x.occurrence.m        # ? (+ x)
                x.occurrence.m = high
                return
            if occurrence(x.occurrence) not in ("", "?"):
                x.problem = name or "group", "repeated item inside an optional group: use raw for the fields that have this structure"
        required = [x for x in entries if not x.occurrence and not hasattr(x, "together")]
        group = [name]
        guards = is_map and len(required) < len(entries)
        for x in entries:
            if x not in required:
                x.inside = getattr(x, "inside", False) or bool(required)
                if is_map and required and not hasattr(x, "guard"):
                    x.guard = group
            elif len(required) == 1 and not guards:
                x.occurrence = maybe
            else:
                x.together = group

    def entries(self, t):
        if len(t.groupChoices) != 1 or getattr(t, "ready", False):
            return
        t.ready = True
        for e in t.groupChoices[0].groupEntries if isinstance(t, ast.Map) else []:
            if e.key and e.occurrence and self.is_fixed(e.key) and occurrence(e.occurrence) != "?":       # * 1 => x: a key is only once
                e.occurrence = None if e.occurrence.n else single(self.node("[? x: uint]")).groupChoices[0].groupEntries[0].occurrence
        if e := repeated(t):
            if not isinstance(t, ast.Map):
                self.repeat_group(e)
            return
        is_map, choice = isinstance(t, ast.Map), t.groupChoices[0]
        if is_map and any(not e.key and occurrence(e.occurrence) in ("+", "1*") for e in choice.groupEntries):
            t.some = len(choice.groupEntries) == 1      # False: not checked
        entries = list(self.flat(choice.groupEntries, is_map))
        # Others are not decoded anyway: no need to say it if they are any
        if is_map:
            others = [e for e in entries if self.is_other(e)]
            for e in others:
                e.others = e.key.type
                e.ignored = self.is_any(e.type)         # no need to say it
                if not e.occurrence:
                    e.occurrence = single(self.node("[1*1 x]")).groupChoices[0].groupEntries[0].occurrence
                elif occurrence(e.occurrence) == "?":
                    e.occurrence = single(self.node("[0*1 x]")).groupChoices[0].groupEntries[0].occurrence
            t.more = any(e.ignored for e in others)
            others = []
        else:
            others = [e for e in entries[-1:] if occurrence(e.occurrence) == "*" and isinstance(x := single(e.type), ast.Typename)
                      and x.name == "any"]
        if len(others) < len(entries):
            entries = [e for e in entries if e not in others]
            t.more = bool(others)
        if not is_group(t):
            names = [x.name for e in entries if not e.key and isinstance(x := single(e.type), ast.Typename)]
            for i, e in enumerate(entries):
                again = occurrence(e.occurrence) not in ("", "?")
                found = None
                if not is_map and not e.key and not again and (found := self.group_item(e)):
                    x = single(found[0])
                    if is_group(x) or isinstance(x, ast.Typename) and self.is_choice(x.name):
                        e.type = found[0]           # SELECT, without a name
                        continue
                self.entry(e, i, is_map, names)
                if is_map:
                    continue
                if found:
                    e.type = found[0]
                    e.items = found[1]
                elif again and e.key:
                    self.repeat_group(e)
                    entries[i] = self.tail(e)
        choice.groupEntries = entries

    def is_any(self, type_):
        seen = set()
        while isinstance(t := single(type_), ast.Typename) and t.name in self.rules and t.name not in seen:
            seen.add(t.name)
            type_ = self.rules[t.name].type
        return isinstance(t, ast.Typename) and t.name == "any"

    def is_other(self, e):
        return e.key and not self.is_fixed(e.key)

    def is_fixed(self, key):
        """Key with one value."""
        t = key.type
        if isinstance(t, ast.Typename) and t.name in self.rules:
            t = single(self.rules[t.name].type)
        return key.hasColon or hasattr(key, "text") or isinstance(t, ast.Value)

    def entry(self, e, i, is_map, names):
        """Gives it a name."""
        if hasattr(e, "others"):
            if not isinstance(e.key.type, ast.Typename):
                e.key = copy.copy(e.key)
                e.key.type = single(self.node(f"v{i}"))
            return
        if e.key:
            if is_number(e.key.type):
                name = f"k{e.key.type.value}".replace("-", "_")
                if is_map and name not in self.rules:
                    self.rules[name] = read(f"{name} = {e.key.type.value}\n")[0]
                elif is_map and (not is_number(x := single(self.rules[name].type)) or x.value != e.key.type.value):
                    stop(name, "also the name of a key")
                e.key = copy.copy(e.key)
                e.key.type, e.key.hasColon = single(self.node(name)), False
            elif is_map and e.key.hasColon and isinstance(e.key.type, ast.Typename) and not hasattr(e.key, "text"):
                e.key = copy.copy(e.key)
                e.key.text = e.key.type.name
            return
        t = single(e.type)
        if is_map:
            return
        own = isinstance(t, ast.Typename) and t.name in self.rules and not hasattr(t, "made") and names.count(t.name) == 1
        name = t.name if own else f"v{i}"
        e.key = single(self.node("[x: uint]")).groupChoices[0].groupEntries[0].key
        e.key.type = single(self.node(name))
        e.unnamed = True

    def is_choice(self, name):
        return name in self.rules and is_group(single(self.rules[name].type))

    def tail(self, e):
        """1* x in an array that has other items: a list, but in the same array."""
        new, item = copy.copy(e), copy.copy(e)
        item.key, new.occurrence, new.tail = None, None, True
        new.type = self.node("[* x]")
        single(new.type).groupChoices[0].groupEntries = [item]
        return new

    # ---- Inline types ----

    def new_rule(self, name, type_):
        if name in self.rules:
            stop(name, "name needed for an inline type")
        self.rules[name] = r = read(f"{name} = uint\n")[0]
        r.type = type_
        self.inline_rule(name)
        return self.node(name)

    def inline_rule(self, name):
        t = single(type_ := self.rules[name].type)
        if t is None:
            self.rules[name].type = self.choice(type_, name, f"{name}-value")
        elif e := repeated(t):
            e.type = self.inline(e.type, f"{name}-entry")
            self.inline_key(e, name)
        elif is_struct(t) and len(t.groupChoices) == 1:
            for e in t.groupChoices[0].groupEntries:
                if hasattr(e, "others") and (inner := parentheses(e.others)) is not None:
                    e.others = self.inline(inner, f"{name}-{e.key.type.name}-key")
                if e.key and isinstance(e.key.type, ast.Typename):
                    e.type = self.inline(e.type, f"{name}-{field_name(e.key)}")
                elif not e.key and is_group(single(e.type)):
                    e.type = self.new_rule(f"{name}-choice", e.type)
        elif is_group(t) and self.selectable([g.groupEntries for g in t.groupChoices]):
            for g in t.groupChoices:
                number, content = self.unwrap(g.groupEntries)
                number = single(number.type)
                content.type = self.inline(content.type, f"{name}-{number.name if isinstance(number, ast.Typename) else number.value}")
        else:
            self.inside(t, f"{name}-value")

    def inline_key(self, e, name):
        """{ * (int / tstr) => x }"""
        if e.key and (inner := parentheses(e.key.type)) is not None:
            e.key = copy.copy(e.key)
            e.key.type = self.inline(inner, f"{name}-key")

    def inside(self, t, name):
        """Content of a tag or of a byte string."""
        if isinstance(t, ast.Tag) and t.typePart:
            t.typePart = self.inline(t.typePart, name)
        elif isinstance(t, ast.Operator) and t.name.literal == "cbor":
            t.controller = self.inline(t.controller, name)

    def inline(self, type_, name):
        while (inner := parentheses(t := single(type_))) is not None:
            type_ = inner
        if t is None:
            others = [x for x in type_.types if not is_null(x)]
            if len(others) > 1 and len(others) == len(type_.types) and not all(is_number(x) for x in others):
                return self.new_rule(name, type_)
            return self.choice(type_, name, name)
        if e := repeated(t):
            e.type = self.inline(e.type, f"{name}-entry")
            self.inline_key(e, name)
        elif is_struct(t) or is_group(t):
            return self.new_rule(name, type_)
        else:
            self.inside(t, name)
        return type_

    def choice(self, type_, name, inner):
        """Each type of a choice has a name. inner: name of what can also be null."""
        types = [x for x in type_.types if not (isinstance(x, ast.Typename) and x.name[0] == "$" and x.name not in self.rules)]
        others = [x for x in types if not is_null(x)]
        nulls = [x for x in types if is_null(x)]
        type_ = copy.copy(type_)
        if len(others) == 1:
            type_.types = [single(self.inline(others[0], inner)) or others[0], *nulls]
        elif nulls and not all(is_number(x) for x in others):
            values = copy.copy(type_)
            values.types = others
            type_.types = [single(self.inline(values, inner)), *nulls]
        elif all(is_number(x) for x in others):
            values = sorted({int(x.value, 0) for x in others})
            if values == list(range(values[0], values[-1] + 1)):
                type_.types = [single(self.node(f"{values[0]}..{values[-1]}")), *nulls]
        else:
            labels = [self.first_constant(x) for x in others]
            type_.types = [x if isinstance(x, ast.Typename) else
                           single(self.new_rule(f"{name}-{labels[i] if labels[i] and labels.count(labels[i]) == 1 else f'v{i}'}", x))
                           for i, x in enumerate(others)]
        return type_

    def first_constant(self, t):
        """Its name, for the group of an array."""
        if hasattr(t, "bare") and (entries := t.groupChoices[0].groupEntries):
            first = single(entries[0].type)
            if isinstance(first, ast.Typename) and first.name in self.rules and isinstance(single(self.rules[first.name].type), ast.Value):
                return first.name
        return None


@dataclass
class Kind:
    kind: str                    # UCDDL_K_*, and PAIRS: a LIST whose items are pairs
    low: int | None = None       # value, length of a string, count of a list
    high: int | None = None
    rule: str | None = None      # MSG, PTR, SELECT
    comment: str = ""
    null: bool = False
    plain: bool = False          # uint without a limit nor type=, or float of any size
    without: bool = False        # float: high is not in the limits
    above: bool = False          # float: low is not in the limits
    default: int | float | None = None       # .default
    items: list = field(default_factory=list)    # LIST: value, PAIRS: key and value
    count: tuple = ()            # BITS: limits
    bits: int = 0                # BITS, FLOAT, NUMF: in C
    data: bytes = b""            # FIXED: encoded item
    values: tuple = ()           # ENUM
    wide: str = ""               # int: l, h: low, high is not in the CDDL, so 64 bits with type=i64
    wraps: tuple = ()            # tags and byte strings around it, from the outside: form, number of the tag
    tag: int = 0                 # TYPED: its own tag, not in wraps
    pointer: bool = False        # SELECT: PTR in C
    bare: bool = False           # LIST: without a header, in an array or inside the form SEQ


@dataclass
class Field:
    name: str
    key: str
    kind: Kind
    optional: bool = False
    default: int | None = None
    where: str = ""
    more: bool = False           # list of the entries of a map that have no field
    tail: bool = False           # list at the end of an array, without its own header
    data: bytes = b""            # KEYS: encoded key
    group: str | None = None     # name of the flag of its optional group
    guard: str | None = None     # same, of the group around: optional, but only if this one is present

    @property
    def soft(self):
        return self.kind.wraps[:1] == (("SOFT", 0),)

    @property
    def repeat(self):
        """Any number of items of the array."""
        return self.kind.bare and not self.kind.wraps

    @property
    def open(self):
        """There can be none."""
        return bool(self.optional or self.group or self.repeat and not self.kind.low)

    @property
    def is_list(self):
        return self.kind.kind in ("LIST", "PAIRS")

    @property
    def nested(self):
        """The group has the flag, and the field also needs its own flag, count or pointer: form INNER."""
        k = self.kind
        return bool(self.group and (k.null or not k.wraps and (self.is_list or k.pointer or k.kind in ("BSTR", "TSTR", "CSTR", "RAW", "PTR")))
                    or self.guard and not k.wraps and self.is_list)

    @property
    def wraps(self):
        return (*([("GUARD", 0)] if self.guard else []), *([("INNER", 0)] if self.nested else []), *self.kind.wraps)

    @property
    def count(self):
        """C type of the count."""
        return "uint8_t" if self.is_list else "uint16_t" if self.kind.kind == "TYPED" else None

    @property
    def size(self):
        """Bytes of an integer in C, or of BYTES."""
        k = self.kind
        match k.kind:
            case "BOOL":
                return 1
            case "BYTES":
                return k.high
            case "BITS" | "FLOAT" | "NUMF":
                return k.bits // 8
            case "HALF":
                return 4
            case "TYPED":
                return 2            # of the count
            case "FIXED":
                return len(k.data)
            case "ENUM" if k.low >= 0:
                return next(n for n in (1, 2, 4) if k.high < 1 << 8 * n)
            case "UINT" | "MASK":
                return next((n for n in (1, 2, 4) if k.high < 1 << 8 * n), 8)
            case "INT" | "ENUM":
                return next((n for n in (1, 2, 4) if -(1 << 8 * n - 1) <= k.low and k.high < 1 << 8 * n - 1), 8)
        return 0

    @property
    def handler(self):
        k = self.kind
        if k.bare:
            return "REPEAT"
        if k.pointer:
            return "PTR"
        if k.kind in ("UINT", "INT") and self.size == 8 and not (k.kind == "UINT" and (k.low, k.high) == (0, 2**64 - 1)):
            return "INT64"
        return {"PAIRS": "LIST", "SELECT": "MSG"}.get(k.kind, k.kind)

    @property
    def has(self):
        """Name of the flag or of the count."""
        if self.count:
            return f"{self.name}_n"
        if self.kind.pointer:
            return None
        if (self.optional and self.default is None) or self.kind.null:
            if self.kind.kind in ("UINT", "MASK", "INT", "BOOL", "BYTES", "MSG", "SELECT", "ENUM", "FIXED", "FLOAT", "HALF", "NUMF", "BITS"):
                return f"has_{self.name}"
        return None


class Row(NamedTuple):
    """A struct ucddl_name of the names of --names."""
    name: str | None            # text of a C string
    sub: str | None
    values: str | None
    key: int | str              # number, length of the key for KEYS, or UCBOR_* for a choice
    kind: str
    arg: int


class Text:
    """C of a printer: texts next to each other in one call."""
    def __init__(self):
        self.items = []

    def put(self, text):
        """text: of a C string."""
        if text:
            self.items.append((True, text))

    def code(self, *lines):
        self.items += [(False, x) for x in lines]

    def add(self, other):
        self.items += other.items

    @staticmethod
    def tab(lines):
        return ["\t" + x if x else x for x in lines]

    def block(self, head, inner):
        """for, or if without else."""
        if body := inner.render():
            self.code(f"{head} {{", *self.tab(body), "}")

    def either(self, test, yes, no, negate):
        """if (test) yes else no. negate: C of the opposite test."""
        a, b = yes.render(), no.render()
        if a and b:
            self.code(f"if ({test}) {{", *self.tab(a), "} else {", *self.tab(b), "}")
        elif a or b:
            self.code(f"if ({test if a else negate}) {{", *self.tab(a or b), "}")

    def render(self):
        out, text = [], ""
        for is_text, x in self.items + [(False, None)]:
            if is_text:
                text += x
                continue
            if text:
                if re.fullmatch(r"[^\\']|\\.|\\[0-7]{3}|'", text):
                    char = {"'": "\\'", '\\"': '"'}.get(text, text)
                    out.append(f"o->out(o->ctx, '{char}');")
                else:
                    out.append(f'ucddl_put(o, "{text}");')
                text = ""
            if x is not None:
                out.append(x)
        return out


class Compiler:
    def __init__(self, cddl, options, prefix):
        self.prefix = prefix
        self.sha = digest(cddl, options)
        self.without = set()
        self.file = self.read_options(options)
        roots = [w for w, opts in self.file.items() if "root" in opts]
        roots += [m[1] for line in cddl.splitlines() if re.search(r";@.*(?<![\w.])root\b", line) and (m := re.match(RULE, line))]
        source = Rules(cddl, self.without, dict.fromkeys(roots))
        if unknown := self.without - source.features:
            stop("options", f"unknown feature: {', '.join(sorted(unknown))}")
        self.rules, self.consts, self.generic, self.alias, self.whole = source.rules, source.consts, source.generic, source.alias, source.whole
        self.literals, self.of_const = source.literals, {}
        self.groups = {new: name for name, new in source.bares.items()}
        self.boxed = self.find_boxed()
        self.notes = self.read_annotations(cddl)
        self.options = self.merge()
        self.used, self.decoded = set(), set()
        self.lim, self.sub, self.done, self.enums = [], [], {}, {}
        self.parsed = {}             # form and fields of a rule
        self.loops = set()           # (rule, rule it uses): a pointer, because the second one needs the first one
        self.comparing = []
        self.tags = {}               # number of the tag of a root
        self.warned = set()
        self.kinds, self.forms = [], []      # handlers, in the order of the tables
        self.appends = {}            # rule: {place: (C name, encoded key, rule of the items)} of its lists with append, in order
        self.streams = {}            # rule: {place: (C name, rule of the items, minimum, maximum)} of its lists with stream, in order

    # ---- Input ----

    @staticmethod
    def check(line, opts):
        if not opts or any(o not in (VALUES if v else FLAGS) for o, v in opts.items()):
            stop("options", line)
        if not re.fullmatch("[1-9][0-9]*", opts.get("max", "1")) or int(opts.get("max", 1)) > 65535:
            stop("options", f"{line}: max is from 1 to 255, or to 65535 for a typed array")
        if opts.get("bits", "u8") not in ("u8", "u16", "u32", "u64"):
            stop("options", f"{line}: bits is one of u8, u16, u32, u64")
        if opts.get("type", "u8") not in TYPES:
            stop("options", f"{line}: type is one of {', '.join(sorted(TYPES))}")
        if opts.get("root", "") not in ("", "enc", "dec"):
            stop("options", f"{line}: root, root=enc or root=dec")
        # As the digits of an uint64_t: put_dec() of ucddl-text.c has no place for more
        if not re.fullmatch("10{0,19}", opts.get("div", "1")):
            stop("options", f"{line}: div is a power of 10, with 19 zeros at most")
        if "print" in opts and not set(opts["print"].split(",")) <= {"json", "line", "yaml", "edn"}:
            stop("options", f"{line}: print is any of json, line, yaml, edn")

    def read_options(self, text):
        options = {}
        for line in text.splitlines():
            where, *rest = line.partition("#")[0].split() or [None]
            if where is None:
                continue
            opts = words(" ".join(rest))
            if where == ".feature" and opts.keys() == {"without"}:
                self.without |= set(opts["without"].split(","))
                continue
            self.check(line, opts)
            if where in options:
                stop("options", f"{line}: second line for {where}")
            options[where] = opts
        return options

    def read_annotations(self, cddl):
        """cddlparser gives a comment to the next node, so they are read here, line by line."""
        notes, rule = {}, None
        for line in cddl.splitlines():
            if m := re.match(RULE, line):
                rule = m[1]
            if ";@" not in line:
                continue
            code, _, note = line.partition(";@")
            m = re.match(RULE + r"""|\s*(?:\?\s*|\+\s*|\d*\*\d*\s*)?(?:&\s*\(\s*)?(?:([\w$@-]+)|"((?:\\.|[^"\\])*)")""", code)
            name = m and (m[2] or m[3] and key_name(re.sub(r"\\(.)", r"\1", m[3])))
            if name and re.fullmatch("-?[0-9]+", name):
                name = f"k{name}".replace("-", "_")
            if not m or not m[1] and f"{rule}.{name}" not in self.places():
                if m and self.without:
                    continue
                stop("annotation without a rule, a constant or a field", line)
            where = m[1] or f"{rule}.{name}"
            for word in note.split():
                # value.max=4: of the values of the list
                path, opt = re.fullmatch(r"((?:[\w-]+\.)*)(.*)", word).groups() if "." in word.partition("=")[0] else ("", word)
                opts = words(opt)
                self.check(line, opts)
                place = notes.setdefault(f"{where}.{path}".rstrip("."), {})
                if place.keys() & opts.keys():
                    stop("annotation", f"{line}: {opt} twice")
                place.update(opts)
        return notes

    def places(self):
        """Rules, and fields of the rules: rule.field. Value: the constant that is the key."""
        result = dict.fromkeys(self.rules | self.generic | self.alias | self.whole)
        for rule, r in (self.generic | self.rules).items():
            for e in Rules.fields(r.type):
                const = not isinstance(single(r.type), ast.Array) and not e.key.hasColon and not hasattr(e.key, "text")
                result[f"{rule}.{field_name(e.key)}"] = e.key.type.name if const else None
            t = single(r.type)
            for e in t.groupChoices[0].groupEntries if isinstance(t, ast.Array) and len(t.groupChoices) == 1 else []:
                if not e.key and isinstance(x := single(e.type), ast.Typename) and self.group_choice(x.name):
                    result[f"{rule}.{x.name}"] = None
        return result

    def targets(self, where):
        """Strength of an option, places where it applies."""
        head, dot, rest = where.partition(".")
        if head in self.consts or head in self.of_const:
            return 0, [where, *(k + dot + rest for k in self.of_const.get(head, []))]
        name, dot2, rest2 = rest.partition(".")
        for strength, alias in (2, self.whole), (1, self.alias):
            if dot and (made := alias.get(f"{head}.{name}")):
                return strength, [where, *(k + dot2 + rest2 for k in made)]
        if not dot and head in self.alias:
            return 1, [where, *self.alias[head]]
        return 3, [where]

    def merge(self):
        """Options of each place. From the weakest: constant and field in the CDDL, constant and field in the file."""
        result, keys = {}, {}
        for where, const in self.places().items():
            if const in self.literals:
                keys.setdefault(const, []).append(where)
        self.of_const = keys
        for source in (self.notes, self.file):
            for level in range(4):
                for where, opts in source.items():
                    head, dot, rest = where.partition(".")
                    strength, places = self.targets(where)
                    if strength != level:
                        continue
                    consts = level == 0
                    if not consts and not dot:
                        self.check_rule(where, opts, where in self.boxed or any("root" in x.get(where, {}) for x in (self.notes, self.file)))
                    if consts and not keys.get(head) and opts.keys() - {"json"}:
                        stop(where, "only json= for a constant that is not a key")
                    for place in places:
                        self.override(result.setdefault(place, {}), opts)
        return result

    @staticmethod
    def check_rule(rule, opts, value):
        if wrong := opts.keys() - (OF_ROOT if value else OF_RULE):
            stop(rule, f"not for a rule: {', '.join(sorted(wrong))}")

    @staticmethod
    def override(old, new):
        if new.keys() & (STORAGE | {"max"}):
            for o in STORAGE:
                old.pop(o, None)
        if new.keys() & {"raw", "skip", "bits", "stream"}:
            for o in ("max", "type"):
                old.pop(o, None)
        old.update(new)

    def check_used(self):
        """An option of the file must have an effect. One of the CDDL can be for another program."""
        places = self.places()
        for where, opts in self.file.items():
            if self.used.isdisjoint(self.targets(where)[1]) and not (opts.keys() <= OF_JSON and where in places):
                stop("options of an unknown or unused rule or field", where)
        for where in self.options.keys() - self.used:
            parent = where.rpartition(".")[0]
            if parent in self.decoded:
                stop("options of an unknown field", where)

    # ---- Types ----

    single, repeated, occurrence, node = staticmethod(single), staticmethod(repeated), staticmethod(occurrence), staticmethod(Rules.node)

    def warn(self, text):
        if text not in self.warned and not getattr(self, "quiet", False):
            print(f"warning: {text}", file=sys.stderr)
        self.warned.add(text)

    def is_enum(self, names):
        return names and all(n in self.consts for n in names)

    def alternatives(self, type_):
        """Names of a choice, None if one of its types has no name."""
        types = getattr(type_, "types", [])
        names = [x.name for x in types if isinstance(x, ast.Typename)]
        return names if types and len(names) == len(types) else None

    def bounds(self, where, node):
        node = self.single(node)
        ends = [node.min, node.max] if isinstance(node, ast.Range) else [node, node]
        values = [int(x.value, 0) if is_number(x) else self.consts.get(getattr(x, "name", None)) for x in ends]
        if isinstance(node, ast.Range) and all(is_float(x) for x in ends):
            values = [float(x.value) for x in ends]
        if None in values:
            stop(where, "limits not supported")
        low, high = values
        if isinstance(low, float):
            if low > high or low == high and node.rangeop.literal == "...":
                stop(where, "no value in the limits")
            return low, high
        if isinstance(node, ast.Range) and (node.rangeop.literal == "..." or node.rangeop.type.name == "EXCLRANGE"):
            high -= 1
        if low > high:
            stop(where, "no value in the limits")
        return low, high

    def enum_kind(self, types):
        """Choice of numbers, or None."""
        values = [int(x.value) if is_number(x) else self.consts.get(getattr(x, "name", None)) for x in types]
        if None in values or not all(INT32[0] <= v <= INT32[1] for v in values):
            return None
        values = sorted(set(values))
        if values[-1] - values[0] == len(values) - 1:
            return Kind("INT" if values[0] < 0 else "UINT", values[0], values[-1])
        return Kind("ENUM", values[0], values[-1], values=tuple(values))

    def find_boxed(self):
        """Lists that contain themselves without a structure nor a choice: they have one, as a root."""
        def inside(type_):
            t = single(type_)
            if t is None:
                others = [x for x in type_.types if not is_null(x)]
                return inside(others[0]) if len(others) == 1 else set()
            if (inner := parentheses(t)) is not None:
                return inside(inner)
            if isinstance(t, ast.Typename):
                return {t.name}
            if isinstance(t, ast.Tag):
                return inside(t.typePart) if t.typePart else set()
            if isinstance(t, ast.Operator):
                return inside(t.controller if t.name.literal == "cbor" else t.type)
            return inside(e.type) if (e := repeated(t)) else set()

        boxed, uses, found = set(), {name: inside(r.type) for name, r in self.rules.items()}, True
        while found:
            found = []
            self.circles(uses, found.append)
            boxed |= {circle[0] for circle in found}
            uses = {name: x - boxed for name, x in uses.items()}
        return boxed

    def not_equal(self, where, kind, node):
        """.ne"""
        data = literal(single(node)) or self.literals.get(getattr(single(node), "name", None))
        if data is None or data[0] >> 5 > 3 or kind.kind not in ("UINT", "INT", "ENUM", "BSTR", "TSTR") or kind.null or any(form != "NE" for form, _ in kind.wraps):
            stop(where, ".ne: only for an integer or a string, and a fixed value")
        if len(data) > 255:
            stop(where, "fixed value too long")
        if (kind.kind in ("BSTR", "TSTR")) != (data[0] >> 5 > 1) or data[0] >> 5 > 1 and (data[0] >> 5 == 3) != (kind.kind == "TSTR"):
            return kind
        if data[0] >> 5 < 2 and not kind.wide and not kind.plain:
            v = self.span(Kind("FIXED", data=data))[0]
            if not kind.low <= v <= kind.high:
                return kind
            if kind.low == kind.high:
                stop(where, "no value in the limits")
            if v == kind.low and kind.kind != "ENUM" and kind.high <= INT64[1]:
                return replace(kind, low=v + 1, kind="UINT" if v == -1 else kind.kind)
            if v == kind.high and kind.kind != "ENUM" and v <= INT64[1] + 1:
                return replace(kind, high=v - 1)
        return replace(kind, wraps=(*kind.wraps, ("NE", data)))

    def wrap(self, where, kind, form, number=0):
        if kind.null:
            stop(where, "null is not supported inside a tag or a byte string")
        return replace(kind, wraps=((form, number), *kind.wraps))

    def kind(self, where, type_, rule=None):
        t = self.single(type_)
        if (data := literal(t)) is not None:
            if len(data) > 255:
                stop(where, "fixed value too long")
            return Kind("FIXED", data=data)
        if isinstance(t, ast.Tag) and t.typePart and (m := re.fullmatch("6\\.([0-9]+)", t.numericPart.literal)) and int(m[1]) < 2**32:
            return self.wrap(where, self.kind(where, t.typePart), "TAG", int(m[1]))
        if isinstance(t, ast.Operator) and t.name.literal == "cbor" and self.kind(where, t.type) == Kind("BSTR"):
            return self.wrap(where, self.kind(where, t.controller), "CBOR")
        if isinstance(t, ast.Operator) and t.name.literal == "eq":
            if literal(single(t.controller)) is None and self.constant(t.controller) is None and getattr(single(t.controller), "name", None) not in self.literals:
                stop(where, ".eq: only for a value")
            return self.kind(where, t.controller)
        if isinstance(t, ast.Operator) and t.name.literal == "default":
            return replace(self.kind(where, t.type, rule), default=self.constant(t.controller))
        if isinstance(t, ast.Operator) and t.name.literal == "ne":
            return self.not_equal(where, self.kind(where, t.type), t.controller)
        if isinstance(t, ast.Operator) and t.name.literal in ("lt", "le", "gt", "ge"):
            kind, others = self.without_ne(self.kind(where, t.type))
            return replace(self.limit_kind(where, kind, t.name.literal, self.constant(t.controller)), wraps=others)
        if isinstance(t, ast.Operator) and t.name.literal in SYNTAX:
            self.warn(f"{where}: .{t.name.literal} is not checked")
            return self.kind(where, t.type)
        if isinstance(t, ast.Operator) and t.name.literal == "bits":
            return self.mask_kind(where, self.kind(where, t.type), self.kind(where, t.controller))
        if isinstance(t, ast.Operator) and t.name.literal == "and":
            (a, others_a), (b, others_b) = (self.without_ne(self.kind(where, x)) for x in (t.type, t.controller))
            return replace(self.both_kind(where, a, b), wraps=(*others_a, *others_b))
        if (inner := parentheses(t)) is not None:
            return self.kind(where, inner, rule)
        if t is None:
            if any(is_null(x) for x in type_.types):
                others = [x for x in type_.types if not is_null(x)]
                if len(others) != 1:
                    return replace(self.enum_kind(others) or stop(where, "choice not supported: use raw"), null=True)
                return replace(self.kind(where, others[0]), null=True)
            names = self.alternatives(type_)
            if kind := self.enum_kind(type_.types):
                if rule and self.is_enum(names):
                    self.enums[rule] = sorted(names, key=self.consts.get)
                    kind.comment = f"enum {self.prefix}_{c_name(rule)}"
                return kind
            if names is None or rule is None:
                stop(where, "choice not supported: use raw")
            return Kind("MSG", rule=rule)
        if isinstance(t, ast.Typename):
            if t.unwrapped:
                inner = self.single(self.rules[t.name].type) if t.name in self.rules else None
                if not isinstance(inner, ast.Tag) or not inner.typePart:
                    stop(where, "~ is only for a tag, or for the content of an array or a map")
                return self.kind(where, inner.typePart)
            match t.name:
                case "float16":
                    return Kind("HALF", bits=16)
                case "float32" | "float16-32":
                    return Kind("FLOAT", bits=32)
                case "float64":
                    return Kind("FLOAT", bits=64)
                case "float" | "float32-64":
                    return Kind("FLOAT", bits=64, plain=True)
                case "number":
                    return Kind("NUMBER")
                case "text" | "bytes":
                    return Kind({"text": "TSTR", "bytes": "BSTR"}[t.name])
                case "uint":
                    return Kind("UINT", 0, 2**64 - 1, plain=True)
                case "int":
                    return Kind("INT", *INT32, wide="lh")
                case "bool":
                    return Kind("BOOL")
                case "true":
                    return Kind("BOOL", 1, 1)
                case "bstr" | "tstr":
                    return Kind(t.name.upper())
            if t.name in self.boxed:
                return Kind("MSG", rule=t.name)
            if t.name in self.rules:
                kind = self.kind(where, self.rules[t.name].type, t.name)
                return self.narrow(t.name, kind, self.option(t.name).get("type"))
        if e := self.repeated(t):
            return self.list_kind(where, e, isinstance(t, ast.Map))
        if isinstance(t, (ast.Map, ast.Array)) and rule:
            return Kind("MSG", rule=rule)
        if isinstance(t, ast.Range):
            low, high = self.bounds(where, t)
            if isinstance(low, float):
                return Kind("FLOAT", low, high, bits=64, plain=True, without=t.rangeop.literal == "..." or t.rangeop.type.name == "EXCLRANGE")
            return Kind("INT" if low < 0 else "UINT", low, high)
        if isinstance(t, ast.Operator) and t.name.literal == "size":
            base = self.kind(where, t.type)
            low, high = self.bounds(where, t.controller)
            if base.kind == "UINT" and low == high and high in range(1, 9):
                return Kind("UINT", 0, 2**(8 * high) - 1)
            if base.kind == "UINT" and base.plain and 1 <= high <= 8:         # at most this size
                return Kind("UINT", 0, 2**(8 * high) - 1)
            if base.kind in ("BSTR", "TSTR"):
                return Kind(base.kind, low, high) if high else Kind("FIXED", data=head({"BSTR": 2, "TSTR": 3}[base.kind], 0))
        stop(where, "type not supported: use raw or skip")

    @staticmethod
    def without_ne(kind):
        """Kind, its .ne"""
        return (replace(kind, wraps=()), kind.wraps) if all(form == "NE" for form, _ in kind.wraps) else (kind, ())

    def narrow(self, where, kind, type_):
        """Option type=: smaller integer than the CDDL says."""
        if type_ is None:
            return kind
        bits = int(type_[1:])
        if type_ == "i64" and kind.wide:
            return replace(kind, low=INT64[0] if "l" in kind.wide else kind.low, high=INT64[1] if "h" in kind.wide else kind.high, wide="")
        if type_[0] == "f":
            if kind.kind != "NUMBER" and not (kind.kind == "FLOAT" and kind.plain):
                stop(where, f"type={type_}: only for number, float and limits with decimals")
            return replace(kind, kind={"NUMBER": "NUMF"}.get(kind.kind, kind.kind), bits=bits, plain=False)
        if kind.kind == "NUMBER":
            low, high = (0, 2**bits - 1) if type_[0] == "u" else (-2**(bits - 1), 2**(bits - 1) - 1)
            if kind.low is not None and kind.low > -math.inf:
                low = max(low, math.floor(kind.low) + 1 if kind.above else math.ceil(kind.low))
            if kind.high is not None and kind.high < math.inf:
                high = min(high, math.ceil(kind.high) - 1 if kind.without else math.floor(kind.high))
            if low > high:
                stop(where, f"type={type_}: no value of the CDDL fits")
            return replace(kind, kind="UINT" if type_[0] == "u" else "INT", low=low, high=high, above=False, without=False)
        if kind.kind != {"u": "UINT", "i": "INT"}[type_[0]]:
            stop(where, f"type={type_}: not for this type")
        if bits == 64 and kind.plain:
            return replace(kind, plain=False)
        if bits >= 8 * Field("", "", kind).size:
            stop(where, f"type={type_}: not smaller than the type of the CDDL")
        low, high = (0, 2**bits - 1) if type_[0] == "u" else (-2**(bits - 1), 2**(bits - 1) - 1)
        low, high = max(low, kind.low), min(high, kind.high)
        if low > high:
            stop(where, f"type={type_}: no value of the CDDL fits")
        return replace(kind, low=low, high=high, plain=False)

    def bits_kind(self, where, type_, bits):
        t = self.single(type_)
        while isinstance(t, ast.Typename) and t.name in self.rules:
            t = self.single(self.rules[t.name].type)
        e = self.repeated(t)
        kind = self.kind(where, e.type) if e and isinstance(t, ast.Array) else None
        if not kind or kind.kind != "UINT" or kind.null:
            stop(where, "bits: only for a list of unsigned numbers")
        high, low, most = min(kind.high, bits - 1), kind.low, min(e.occurrence.m, 2**32 - 1)
        if low > high or e.occurrence.n > high - low + 1:
            stop(where, f"bits=u{bits}: too small")
        return Kind("BITS", low, high, comment="bit n: n is in the list", count=(e.occurrence.n, most), bits=bits)

    def list_kind(self, where, e, pairs):
        most = self.option(where).get("max")
        if most is None:
            stop(where, "list: use max=n, raw or skip")
        if int(most) > 255:
            stop(where, "max is from 1 to 255")
        low, high = e.occurrence.n, min(e.occurrence.m, int(most))
        if low > high:
            stop(where, "max below the minimum of the CDDL")
        items = []
        if pairs:
            key = self.field(f"{where}.key", "key", "0", e.key.type, False)
            if key is None or not self.is_key(key.kind):
                stop(where, "only integers and strings are supported as keys: use raw")
            items.append(key)
        bare = hasattr(e, "bare")
        if bare and isinstance(t := single(e.type), ast.Typename) and self.group_choice(t.name):
            items.append(Field("value", "0", self.select_kind(where, t.name), where=f"{where}.value"))
        else:
            items.append(self.field(f"{where}.value", "value", "0", e.type, False))
        if items[-1] is None or items[-1].kind.kind == "FIXED":
            stop(where, "list of nothing: use raw")
        items[0].key = str(low)
        return Kind("PAIRS" if pairs else "LIST", low, high, items=items, bare=bare, wraps=(("SEQ", 0),) if bare else ())

    def select_kind(self, where, rule):
        return Kind("SELECT", rule=rule, pointer=self.in_loop(where, rule))

    def in_loop(self, where, rule):
        return (where.partition(".")[0], rule) in self.loops

    def constant(self, node):
        """Number or bool, or None."""
        t = single(node)
        if is_number(t):
            return int(t.value, 0)
        if is_float(t):
            return float(t.value)
        name = getattr(t, "name", None)
        return {"false": 0, "true": 1}.get(name, self.consts.get(name)) if isinstance(name, str) else None

    def limit_kind(self, where, kind, op, v):
        """.lt, .le, .gt, .ge"""
        if v is None:
            stop(where, "limits not supported")
        if kind.kind not in ("UINT", "INT", "FLOAT", "NUMBER") or kind.null or kind.wraps:
            stop(where, f".{op}: not for this type")
        if kind.kind in ("FLOAT", "NUMBER"):
            low, high = (-math.inf, math.inf) if kind.low is None else (kind.low, kind.high)
            above, without = kind.above, kind.without
            if op[0] == "g":
                low, above = max((low, above), (float(v), op == "gt"))
            elif v < high or v == high and op == "lt":
                high, without = float(v), op == "lt"
            if low > high or low == high and (above or without):
                stop(where, "no value in the limits")
            return replace(kind, low=low, high=high, above=above, without=without)
        if isinstance(v, float):
            stop(where, f".{op}: limit with decimals for an integer")
        low, high = None if "l" in kind.wide else kind.low, None if "h" in kind.wide else kind.high
        if op[0] == "g":
            v += op == "gt"
            low = v if low is None else max(low, v)
        else:
            v -= op == "lt"
            high = v if high is None else min(high, v)
        wide = ("l" if low is None else "") + ("h" if high is None else "")
        if low is not None and low >= 0:
            high, wide = 2**64 - 1 if high is None else high, ""
        ends = INT32 if all(x is None or INT32[0] <= x <= INT32[1] for x in (low, high)) else INT64
        low, high = ends[0] if low is None else low, ends[1] if high is None else high
        if low > high:
            stop(where, "no value in the limits")
        return replace(kind, kind="INT" if low < 0 else "UINT", low=low, high=high, wide=wide, plain=low >= 0 and high == 2**64 - 1)

    def mask_kind(self, where, base, bits):
        """.bits"""
        if base.kind != "UINT" or base.low != 0 or base.high & (base.high + 1) or base.wraps or base.null:
            stop(where, ".bits: only for uint")
        if bits.kind == "FIXED" and bits.data[0] >> 5 == 0:
            values = {self.span(bits)[0]}
        elif bits.kind in ("UINT", "ENUM") and bits.low >= 0:
            values = set(bits.values) or set(range(bits.low, min(bits.high, 64) + 1))
        else:
            stop(where, ".bits: only for a choice of numbers")
        mask = sum(1 << v for v in values if v < 64) & base.high
        if not mask:
            stop(where, ".bits: no bit that fits")
        comment = f"bits: {bits.comment}" if bits.comment else ""
        return Kind("MASK" if mask & (mask + 1) else "UINT", 0, mask, comment=comment)

    def both_kind(self, where, a, b):
        """.and of two numbers, or of two strings."""
        if a.wraps or b.wraps or a.null or b.null:
            stop(where, ".and: not for these types")
        if "ENUM" in (a.kind, b.kind) and {a.kind, b.kind} <= {"ENUM", "INT", "UINT"}:
            a, b = (a, b) if a.kind == "ENUM" else (b, a)
            values = [v for v in a.values if (v in b.values if b.values else b.low <= v <= b.high or v < b.low and "l" in b.wide or v > b.high and "h" in b.wide)]
            if not values:
                stop(where, "no value in the limits")
            return replace(self.enum_kind([self.single(self.node(str(v))) for v in values]), comment=a.comment)
        if a.kind == b.kind and a.kind in ("BSTR", "TSTR"):
            low, high = max(a.low or 0, b.low or 0), min(math.inf if x.high is None else x.high for x in (a, b))
            if low > high:
                stop(where, "no size in the limits")
            return a if b.low is None else replace(a, low=low, high=high)
        if a.kind == b.kind == "FIXED" and a.data == b.data:
            return a
        if a.kind in ("INT", "UINT") and b.kind in ("INT", "UINT", "NUMBER") or a.kind in ("FLOAT", "NUMBER") and b.kind == "NUMBER":
            pass
        elif b.kind in ("INT", "UINT") and a.kind == "NUMBER":
            a, b = b, a
        elif not (a.kind == b.kind == "FLOAT" and (a.bits == b.bits or b.plain)):
            stop(where, ".and: not for these types")
        for op, end, wide, without in ("ge", b.low, "l", b.above), ("le", b.high, "h", b.without):
            if end is not None and abs(end) != math.inf and wide not in b.wide:
                if isinstance(end, float) and a.kind in ("INT", "UINT"):
                    end, without = (math.floor(end) + 1 if without else math.ceil(end)) if op == "ge" else (math.ceil(end) - 1 if without else math.floor(end)), False
                a = self.limit_kind(where, a, {"ge": "gt", "le": "lt"}[op] if without else op, end)
        return a

    def typed_kind(self, where, kind, most, optional):
        """Typed array, copied in a C array."""
        tag = kind.wraps[-1][1] if kind.wraps and kind.wraps[-1][0] == "TAG" else None
        if tag not in TYPED:
            stop(where, "max: only for a list or a little endian typed array")
        if optional and len(kind.wraps) > 1:
            stop(where, "an optional typed array inside a tag or a byte string is not supported with max")
        size = self.typed_size(tag)
        low, high = -(-(kind.low or 0) // size), most if kind.high is None else min(most, kind.high // size)
        if low > high:
            stop(where, "max below the minimum of the CDDL, or no size that fits")
        if high * size > 65535:
            stop(where, "max: more than 65535 bytes")
        return Kind("TYPED", low, high, wraps=kind.wraps[:-1], tag=tag, null=kind.null)

    @staticmethod
    def typed_size(tag):
        """As the handlers."""
        return 1 << (tag & 3) + (tag >> 4 & 1)

    def untyped(self, kind):
        """TYPED as a byte string in a tag, to compare it."""
        if kind.kind != "TYPED":
            return kind
        size = self.typed_size(kind.tag)
        return replace(kind, kind="BSTR", low=kind.low * size, high=kind.high * size, wraps=(*kind.wraps, ("TAG", kind.tag)), tag=0)

    # ---- Fields ----

    def is_key(self, kind):
        """Integer or string, or a choice of them."""
        if kind.kind == "MSG" and self.single(self.rules[kind.rule].type) is None and not kind.wraps:
            self.parse(kind.rule)
            return kind.rule in self.parsed and all(self.is_key(f.kind) for f in self.parsed[kind.rule][1])
        return (kind.kind in ("UINT", "INT", "ENUM", "TSTR", "CSTR", "BSTR", "BYTES") or kind.kind == "FIXED" and kind.data[0] >> 5 < 4) and not kind.null

    def option(self, where):
        self.used.add(where)
        return self.options.get(where, {})

    def field(self, where, c, key, type_, optional):
        """None: skipped."""
        opts = self.option(where)
        if where in self.rules:     # root: these are for the rule
            opts = {o: v for o, v in opts.items() if o not in ("name", "type")}
        if "skip" in opts:
            return None
        if "limits" in opts and where not in self.rules:
            stop(where, "limits: for a rule")
        streamed = None
        if "bits" in opts:
            kind = self.bits_kind(where, type_, int(opts["bits"][1:]))
        elif "stream" in opts:
            if "raw" in opts:
                stop(where, "stream: not with raw")
            if "max" in opts:
                stop(where, "stream: no max=, the list is not in the structure")
            streamed = self.stream_list(where, type_)
            kind = Kind("RAW", comment="the list itself, for {next}_next()")
        else:
            kind = Kind("RAW") if "raw" in opts else self.kind(where, type_)
        if kind.kind not in ("RAW", "BITS"):
            self.decoded.add(where)
        kind = self.narrow(where, kind, opts.get("type"))
        if kind.kind == "NUMBER":
            stop(where, "number: use type=f32 or type=f64, or type=i32 for example if there are only integers")
        if kind.plain and kind.kind == "FLOAT":
            self.warn(f"{where}: double, add type=f32 or type=f64 to the options")
        elif kind.plain:
            self.warn(f"{where}: uint64_t, add type= to the options")
        for opt, of, to in (("cstr", "TSTR", "CSTR"), ("ptr", "MSG", "PTR"), ("inline", "BSTR", "BYTES")):
            if opt in opts:
                if kind.kind != of:
                    stop(where, f"{opt}: not for this type")
                kind = replace(kind, kind=to)
        if kind.kind == "MSG" and self.in_loop(where, kind.rule):
            kind = replace(kind, kind="PTR")
        if "soft" in opts:
            if kind.kind != "MSG" or not optional or kind.null:
                stop(where, "soft: only for an optional structure")
            kind = self.wrap(where, kind, "SOFT")
        if "max" in opts and kind.kind not in ("LIST", "PAIRS"):
            kind = self.typed_kind(where, kind, int(opts["max"]), optional) if kind.kind == "BSTR" else stop(where, "max: not a list" + (f", its options are on the rule {kind.rule}" if kind.rule else ""))
        if kind.kind == "BYTES" and (kind.low is None or kind.low != kind.high or not 1 <= kind.high <= 255):
            stop(where, "inline: only for a fixed size, from 1 to 255")
        if kind.null and (optional or kind.kind in ("LIST", "PAIRS", "TYPED")):
            stop(where, "null is not supported for a list or an optional field: use raw")
        default = None
        if "default" in opts and kind.kind != "RAW":
            if not optional or kind.kind not in ("UINT", "MASK", "INT", "BOOL", "ENUM", "FLOAT", "HALF", "NUMF") or kind.wraps:
                stop(where, "default: only for an optional number or bool")
            default = {"false": 0, "true": 1}.get(opts["default"])
            if kind.kind in ("FLOAT", "HALF", "NUMF"):
                default = float(opts["default"])
            elif default is None:
                default = int(opts["default"], 0)
        elif optional and kind.default is not None and not kind.wraps and kind.kind in ("UINT", "MASK", "INT", "BOOL", "ENUM", "FLOAT", "HALF", "NUMF"):
            default = float(kind.default) if kind.kind in ("FLOAT", "HALF", "NUMF") else kind.default
            # Otherwise a has_ flag
            if not INT32[0] <= default <= INT32[1] and kind.kind in ("UINT", "MASK", "INT") or default and kind.kind in ("FLOAT", "NUMF") and kind.bits == 64:
                default = None
        if kind.kind == "BOOL" and kind.low == 1 and optional and not kind.wraps:
            if default:
                stop(where, "default: only false for true")
            default = 0             # absent is the only way to say false
        if kind.kind == "BITS" and optional:
            default = 0
        c = opts.get("name") or c
        if c in KEYWORDS or not re.fullmatch(r"[A-Za-z_]\w*", c):
            stop(where, f"{c} cannot be a C name: use name=")
        if streamed:
            # By place: the rules can be parsed twice, see cut()
            lists = self.streams.setdefault(where.partition(".")[0], {})
            lists[where] = (c, *streamed)
            if len(lists) > 8:
                stop(where, "stream: 8 lists of a rule at most")
        return Field(c, key, kind, optional, default, where)

    def group_choice(self, name):
        """[(number, type, name of the number)] of a group ((0, a) // (1, b)), or None."""
        t = single(self.rules[name].type) if name in self.rules else None
        if not isinstance(t, ast.Group) or isinstance(t, (ast.Map, ast.Array)):
            return None
        result = []
        for choice in t.groupChoices:
            entries = choice.groupEntries
            while len(entries) == 1 and type(g := self.single(entries[0].type)) is ast.Group:
                if len(g.groupChoices) != 1:
                    return None
                entries = g.groupChoices[0].groupEntries
            if len(entries) != 2 or any(e.occurrence for e in entries):
                return None
            first = self.single(entries[0].type)
            number = self.consts.get(getattr(first, "name", None), int(first.value, 0) if is_number(first) else None)
            if number is None or not 0 <= number < 255:
                return None
            result.append((number, entries[1].type, getattr(first, "name", None)))
        return result

    def key(self, e):
        """Encoded key of an entry of a map, or None."""
        if e.key is None or not isinstance(e.key.type, ast.Typename):
            return None
        if (text := getattr(e.key, "text", None)) is not None:
            return head(3, len(text.encode())) + text.encode()
        return self.literals.get(e.key.type.name)

    @staticmethod
    def small(key):
        """0 to 255."""
        return key[0] < 25

    def entries(self, rule):
        """(name, C name, key, type, optional, tail, group, guard) of a map or array. type None: group choice.
        group: the same object for each entry of an optional group. guard: that of the group around."""
        t = self.single(self.rules[rule].type)
        if not isinstance(t, (ast.Map, ast.Array)) or len(t.groupChoices) != 1:
            stop(rule, "type not supported: use raw for the fields that have this rule")
        is_map, result, full = isinstance(t, ast.Map), [], self.same_short(t)
        for e in t.groupChoices[0].groupEntries:
            if hasattr(e, "others"):
                continue
            if hasattr(e, "problem"):
                stop(*e.problem)
            occurrence = self.occurrence(e.occurrence)
            group, together = self.single(e.type), getattr(e, "together", None)
            if not is_map and not e.key and occurrence in ("", "?") and isinstance(group, ast.Typename) \
                    and self.group_choice(group.name):
                result.append((group.name, group.name, b"", None, occurrence == "?", False, together, None))
                continue
            name = field_name(e.key) if e.key and isinstance(e.key.type, ast.Typename) else None
            key = self.key(e) if is_map else b""
            if name is None or key is None or occurrence not in ("", "?"):
                stop(rule, "entry not supported: use raw for the fields that have this rule")
            if len(key) > 255:
                stop(rule, f"{name}: key too long")
            if is_map and key in [x[2] for x in result]:
                stop(rule, f"{name}: second entry with this key")
            optional = occurrence == "?"
            if optional and self.can_be_null(e.type) and not self.options.get(f"{rule}.{name}", {}).keys() & {"raw", "skip"}:
                optional, together = False, [None]          # as ? (a: x / null): 2 flags
            result.append((name, self.short_key(e.key, is_map and not full and not hasattr(e.key, "text")), key, e.type, optional,
                           getattr(e, "tail", False), together, getattr(e, "guard", None)))
        return is_map, result

    def can_be_null(self, type_):
        seen = set()
        while isinstance(t := self.single(type_), ast.Typename) and t.name in self.rules and t.name not in seen:
            seen.add(t.name)
            type_ = self.rules[t.name].type
        return t is None and any(is_null(x) for x in type_.types)

    def others(self, rule):
        """Lists of the entries of a map that have no field."""
        result = []
        for e in self.single(self.rules[rule].type).groupChoices[0].groupEntries:
            if not hasattr(e, "others"):
                continue
            opts = self.option(where := f"{rule}.{e.key.type.name}")
            if "skip" in opts or e.ignored and "max" not in opts:
                continue
            if "max" not in opts:
                stop(where, "the other entries of a map: use max=n, or skip")
            if opts.keys() - {"max", "name"}:
                stop(where, "the other entries of a map: only max=, name= or skip")
            self.decoded.add(where)
            pair = copy.copy(e)
            pair.key = copy.copy(e.key)
            pair.key.type = e.others
            c = opts.get("name") or f"others{len(result) + 1 if result else ''}"
            kind = self.list_kind(where, pair, True)
            types = self.key_types(kind.items[0].kind)
            kind.items[1].key = str(sum(1 << i for i, name in enumerate(MAJOR) if name in types))
            result.append(Field(c, "0", kind, where=where, more=True))
        return result

    def key_types(self, kind):
        if kind.kind == "MSG":
            return set().union(*(self.key_types(f.kind) for f in self.parsed[kind.rule][1]))
        return self.cbor_types(kind)

    def same_short(self, t):
        """a-label and b-label in the same map: they keep their whole name."""
        names = [self.short_key(e.key, True) for e in t.groupChoices[0].groupEntries
                 if e.key and isinstance(e.key.type, ast.Typename) and not hasattr(e.key, "text") and not hasattr(e, "others")]
        return isinstance(t, ast.Map) and len(set(names)) < len(names)

    @staticmethod
    def short(name, is_map):
        """Keys of a map have a prefix."""
        return (name.partition("-")[2] or name) if is_map else name

    def short_key(self, key, is_map):
        """The label of &(label: 1) has no prefix."""
        return key.type.label if hasattr(key.type, "label") else self.short(key.type.name, is_map)

    @staticmethod
    def choice_name(name, rule, head, i):
        name = c_name(name.removeprefix(f"{rule}-").removeprefix(head))
        return f"v{i}" if name in KEYWORDS or name == "type" else name

    def choice_fields(self, rule):
        result, head = [], rule.split("-")[0] + "-"
        for x in self.alternatives(self.rules[rule].type):
            f = self.field(f"{rule}.{x}", self.choice_name(self.groups.get(x, x), rule, head, len(result)), "", self.rules[rule].type.types[len(result)],
                           False)
            if f is None or f.has and not f.count:
                stop(rule, "choice: skip and null are not supported")
            if f.kind.kind == "RAW" or f.kind.kind == "FIXED" and f.kind.data[0] in (0xf6, 0xf7):
                stop(rule, "choice: type not supported")
            result.append(f)
        self.check_type(rule, result)
        types = [self.cbor_type(f.kind) for f in result]
        if None in types or len(set(types)) < len(types):
            for i, f in enumerate(result):
                f.key = str(i)
            return "FIRST", result
        for f, type_ in zip(result, types):
            f.key = type_
        return "CHOICE", result

    def unboxed(self, kind):
        """The value itself, for a rule that has a structure only because it is recursive."""
        if kind.kind in ("MSG", "PTR") and kind.rule in self.boxed and kind.rule in self.parsed:
            form, (f,) = self.parsed[kind.rule]
            wraps = () if form == "INNER" else ((form, self.tags[kind.rule]),)
            return replace(f.kind, wraps=(*kind.wraps, *wraps, *f.kind.wraps), null=kind.null or f.kind.null)
        return kind

    def cbor_types(self, kind):
        """Empty for a choice."""
        kind = self.unboxed(self.untyped(kind))
        if kind.wraps[:1] and kind.wraps[0][0] == "SOFT":
            return self.cbor_types(Kind("RAW"))         # any item
        while kind.wraps and kind.wraps[0][0] == "NE":
            kind = replace(kind, wraps=kind.wraps[1:])
        if kind.wraps:
            return {{"TAG": "UCBOR_TAG", "SEQ": "UCBOR_ARRAY"}.get(kind.wraps[0][0], "UCBOR_BSTR")}
        if kind.kind == "FIXED":
            major = kind.data[0] >> 5
            return {MAJOR[major] if major < 4 else "UCBOR_BOOL" if kind.data[0] < 0xf9 else "UCBOR_FLOAT"}
        if kind.kind in ("INT", "ENUM"):
            return {*(["UCBOR_UINT"] if kind.high >= 0 else []), *(["UCBOR_NINT"] if kind.low < 0 else [])}
        if kind.kind == "NUMF":
            return {"UCBOR_UINT", "UCBOR_NINT", "UCBOR_FLOAT"}
        if kind.kind in ("MSG", "PTR"):
            t = self.single(self.rules[kind.rule].type)
            if kind.rule in self.boxed and isinstance(t, (ast.Tag, ast.Operator)):       # not parsed yet
                return {"UCBOR_TAG" if isinstance(t, ast.Tag) else "UCBOR_BSTR"}
            return {"UCBOR_MAP" if isinstance(t, ast.Map) else "UCBOR_ARRAY"} if is_struct(t) and not hasattr(t, "bare") else set()
        return {CBOR_TYPES[kind.kind]}

    def cbor_type(self, kind):
        """None if there are several."""
        types = self.cbor_types(kind)
        return types.pop() if len(types) == 1 else None

    # ---- Choice of the first that fits ----

    @staticmethod
    def span(kind):
        """(low, high, values) of a number, of a bool, or of the length of a string or list."""
        if kind.kind in ("FLOAT", "HALF", "NUMF"):
            low, high = (-math.inf, math.inf) if kind.low is None else (kind.low, kind.high)
            return math.nextafter(low, math.inf) if kind.above else low, math.nextafter(high, -math.inf) if kind.without else high, None
        if kind.kind == "FIXED" and kind.data[0] > 0xf8:
            v = struct.unpack({3: ">e", 5: ">f", 9: ">d"}[len(kind.data)], kind.data[1:])[0]
            return v, v, None
        if kind.kind == "FIXED":
            major, info = kind.data[0] >> 5, kind.data[0] & 31
            n = info if info < 24 or major == 7 else int.from_bytes(kind.data[1:1 + (1 << info - 24)], "big")
            n = {1: -1 - n, 7: int(kind.data == b"\xf5")}.get(major, n)
            return n, n, None
        low, high = (kind.low or 0, 2**64 if kind.high is None else kind.high) if kind.kind != "BITS" else kind.count
        return low, high, set(kind.values) or None

    def refuses(self, a, b):
        """The decoder of a refuses each b."""
        if not self.loops:
            return self.refuses_kind(a, b)
        if (both := (repr(a), repr(b))) in self.comparing:
            return False            # inside itself: the difference has to be somewhere else
        self.comparing.append(both)
        result = self.refuses_kind(a, b)
        self.comparing.pop()
        return result

    def refuses_kind(self, a, b):
        a, b = (self.unboxed(self.untyped(x)) for x in (a, b))
        for x, y in (a, b), (b, a):
            if x.wraps and x.wraps[0][0] == "NE":
                return y.kind == "FIXED" and not y.wraps and y.data == x.wraps[0][1] or self.refuses(replace(x, wraps=x.wraps[1:]), y)
        if any(x.null and y.kind == "FIXED" and y.data == SIMPLE["null"] for x, y in ((a, b), (b, a))):
            return False
        if self.is_items(a) or self.is_items(b):
            return self.refuses_items(self.kind_items(a)[0], self.kind_items(b)[0])
        if self.is_sequence(a) or self.is_sequence(b):
            return not (self.cbor_types(a) or {"UCBOR_ARRAY"}) & (self.cbor_types(b) or {"UCBOR_ARRAY"}) or self.refuses_items(self.content(a), self.content(b))
        for x, y, swap in (a, b, False), (b, a, True):
            if not x.wraps and x.kind in ("MSG", "PTR") and self.parsed[x.rule][0] in ("CHOICE", "FIRST"):
                return all(self.refuses(*((y, f.kind) if swap else (f.kind, y))) for f in self.parsed[x.rule][1]) \
                    and not (a.null and b.null)
        if a.null and b.null or "RAW" in (a.kind, b.kind) or "SELECT" in (a.kind, b.kind) or any(x.wraps[:1] and x.wraps[0][0] == "SOFT" for x in (a, b)):
            return False
        if a.wraps and b.wraps and a.wraps[0][0] == b.wraps[0][0]:
            return a.wraps[0][1] != b.wraps[0][1] or \
                self.refuses(replace(a, wraps=a.wraps[1:], null=False), replace(b, wraps=b.wraps[1:], null=False))
        if not self.cbor_types(a) & self.cbor_types(b):
            return True
        if a.wraps or b.wraps:
            x, y = (a, b) if a.wraps else (b, a)
            inner = replace(x, wraps=x.wraps[1:])
            empty = x.wraps[0][0] == "CBOR" and self.form(inner)[0] == "GROUP" and not self.least(inner)       # .cborseq
            return self.span(y)[1] == 0 and not empty           # .cbor is never empty
        structs = [k.kind in ("MSG", "PTR") for k in (a, b)]
        if any(structs):
            return all(structs) and self.refuses_struct(a.rule, b.rule)
        if a.kind == b.kind == "FIXED":
            return a.data != b.data
        (low_a, high_a, values_a), (low_b, high_b, values_b) = self.span(a), self.span(b)
        if high_a < low_b or high_b < low_a:
            return True
        if values_a and values_b:
            return not values_a & values_b
        return any(values and not any(low <= v <= high for v in values)
                   for values, low, high in ((values_a, low_b, high_b), (values_b, low_a, high_a)))

    # ---- Items of an array without a fixed number ----

    def form(self, kind):
        return self.parsed[kind.rule] if kind.kind in ("MSG", "PTR") and not kind.wraps else (None, [])

    def is_items(self, kind):
        """Not always one item."""
        form, fields = self.form(kind)
        return kind.kind == "SELECT" or form == "GROUP" or form == "FIRST" and any(self.is_items(f.kind) for f in fields)

    def is_sequence(self, kind):
        return kind.wraps[:1] == (("SEQ", 0),) or self.form(kind)[0] == "SEQ"

    def width(self, f):
        """Items of a field if it always has the same number, or None."""
        if f.open:
            return None
        if f.repeat:
            one = self.width_kind(f.kind.items[0].kind)
            return f.kind.low * one if one and f.kind.low == f.kind.high and f.kind.low * one < 256 else None
        return self.width_kind(f.kind)

    def width_kind(self, kind):
        form, fields = self.form(kind)
        if form == "GROUP":
            widths = [self.width(f) for f in fields]
            return None if None in widths else sum(widths)
        if form == "FIRST":
            widths = {self.width_kind(f.kind) for f in fields}
            return widths.pop() if len(widths) == 1 else None
        return 2 if kind.kind == "SELECT" else 1

    def least(self, kind):
        """Items that it needs."""
        form, fields = self.form(kind)
        if form == "GROUP":
            return sum(self.least_field(f) for f in fields)
        return min(self.least(f.kind) for f in fields) if form == "FIRST" else 2 if kind.kind == "SELECT" else 1

    def least_field(self, f):
        return 0 if f.open else f.kind.low * self.least(f.kind.items[0].kind) if f.repeat else self.least(f.kind)

    def kind_items(self, kind):
        """Kinds that each of its items can have, as long as their number is known. Is it all?"""
        form, fields = self.form(kind)
        if kind.kind == "SELECT":
            return [[Kind("UINT", 0, 2**64 - 1)]], False
        if form == "GROUP":
            return self.next_items(fields, None), not any(f.open or not self.field_items(f)[1] for f in fields)
        if form == "FIRST" and self.is_items(kind):
            return [sum(x, []) for x in zip(*(self.kind_items(f.kind)[0] for f in fields))], False
        return [[kind]], True

    def field_items(self, f):
        return (self.kind_items(f.kind.items[0].kind)[0], False) if f.repeat else self.kind_items(f.kind)

    def next_items(self, fields, after=()):
        """As kind_items(), for some fields. after: kinds of the item after them, None if not known."""
        result = []
        for i, f in enumerate(fields):
            if f.open:
                kinds, group = [], None
                for g in fields[i:]:
                    if not g.group or g.group != group:
                        kinds += self.field_items(g)[0][0] if self.field_items(g)[0] else []
                    group = g.group
                    if not g.open:
                        break
                else:
                    if after is None:
                        return result
                    kinds += after
                return [*result, kinds]
            items, all_ = self.field_items(f)
            result += items
            if not all_:
                return result
        return [*result, list(after)] if after else result

    def content(self, kind):
        """Items of an array."""
        if kind.kind in ("LIST", "PAIRS") and kind.wraps in ((), (("SEQ", 0),)):
            return self.kind_items(kind.items[0].kind)[0] if kind.low else []
        return self.next_items(self.form(kind)[1]) if self.form(kind)[0] in ("SEQ", "ARRAY", "TAIL") else []

    def refuses_items(self, a, b):
        return any(all(self.refuses(x, y) for x in kinds_a for y in kinds_b) for kinds_a, kinds_b in zip(a, b))

    def check_items(self, fields, after=None):
        """The decoder reads an optional or repeated item if it fits: it must not fit if it is the next one.
        after: None at the end of an array, otherwise kinds of the next item."""
        for f in fields:
            if not self.least(f.kind.items[0].kind if f.repeat else f.kind):
                stop(f.where, "a group that is repeated or in a choice cannot be empty")
        for i, f in enumerate(fields):
            rest = fields[i + 1:]
            if f.group and i and fields[i - 1].group == f.group:
                continue
            while f.group and rest and rest[0].group == f.group:
                rest = rest[1:]
            follow = self.next_items(rest, after or [])
            kind = f.kind.items[0].kind if f.repeat else f.kind
            items = self.kind_items(kind)[0]
            # With a single optional item, the number of items is enough
            count = not f.repeat and after is None and all(self.width(g) for g in rest)
            if (f.open or f.repeat) and follow and not count and not self.refuses_items(items, follow):
                stop(f.where, "also accepts the item after it: they need different types or fixed values")
            self.check_groups(kind, (follow[0] if follow else []) + (items[0] if f.repeat else []))

    def check_groups(self, kind, after):
        form, fields = self.form(kind)
        if form == "GROUP":
            self.check_items(fields, after)
        elif form == "FIRST":
            for f in fields:
                self.check_groups(f.kind, after)

    def lists_of(self, fields):
        for f in fields:
            if f.is_list:
                yield f
                yield from self.lists_of(f.kind.items)

    def layout(self, rule):
        """Key or position, (field or None if skipped, optional) of each entry. Are there more items?"""
        is_map, entries = self.entries(rule)
        fields, result, at = {f.where: f for f in self.parsed[rule][1]}, {}, 0
        for name, _, key, type_, optional, tail, group, _ in entries:
            optional = optional or bool(group)
            if tail:
                return result, True
            result[key if is_map else at] = fields.get(f"{rule}.{name}"), optional
            at += 1
            if type_ is None:       # 2 items
                result[at] = None, False
                at += 1
        return result, self.parsed[rule][0] == "OPEN"

    def refuses_struct(self, a, b):
        (a, _), (b, more) = self.layout(a), self.layout(b)
        for key, (f, optional) in a.items():
            if f is None:
                continue            # skipped: not checked
            if key not in b:
                if not optional and not more:
                    return True
            elif not (optional and b[key][1]) and b[key][0] and self.refuses(f.kind, b[key][0].kind):
                return True
        return False

    def check_first(self, rule, fields):
        for i, a in enumerate(fields):
            for b in fields[i + 1:]:
                if not self.refuses(a.kind, b.kind):
                    stop(rule, f"choice: {a.name} also accepts {b.name}, put {b.name} before or add a field with different fixed values")

    def select_fields(self, rule):
        result = []
        choices = self.group_choice(rule)
        types = [getattr(self.single(type_), "name", None) for _, type_, _ in choices]
        for number, type_, label in choices:
            t = self.single(type_)
            name = c_name(t.name.removeprefix(f"{rule}-")) if isinstance(t, ast.Typename) else f"v{number}"
            if label and (types.count(getattr(t, "name", None)) > 1 or not isinstance(t, ast.Typename)):
                name = c_name(label)        # the same type for several numbers
            if name == str(number) or name in KEYWORDS:
                name = f"v{number}"
            where = f"{rule}.{number}"
            if is_null(t):
                f = Field(f"null{number}", str(number), Kind("FIXED", data=SIMPLE["null"]), where=where)
            else:
                f = self.field(where, name, str(number), type_, False)
                if f is None or f.has and not f.count:
                    stop(rule, "group choice: skip and null are not supported")
            if any(g.name == f.name or g.key == f.key for g in result):
                stop(where, "same name or number as another one: use name=")
            result.append(f)
        self.check_type(rule, result)
        return result

    @staticmethod
    def check_type(rule, fields):
        if any(f.name == "type" for f in fields):
            stop(rule, "type cannot be a C name in a choice: use name=")

    def is_value(self, rule):
        """Root that is neither a structure nor a choice between types."""
        t = self.single(type_ := self.rules[rule].type)
        if t is None:
            names = self.alternatives(type_)
            return not names or self.is_enum(names) or any(is_null(x) for x in type_.types)
        return not self.group_choice(rule) and not (is_struct(t) and not self.repeated(t))

    def value_fields(self, rule):
        """The first tag or byte string is the form."""
        f = self.field(rule, "value", "0", self.rules[rule].type if rule in self.boxed else self.node(rule), False)
        if not f.kind.wraps or f.kind.null:
            return "INNER", [f]
        (form, self.tags[rule]), *wraps = f.kind.wraps
        return form, [replace(f, kind=replace(f.kind, wraps=tuple(wraps)))]

    def fields(self, rule):
        """Form, fields."""
        if self.is_value(rule):
            return self.value_fields(rule)
        self.check_rule(rule, self.option(rule), False)
        if self.group_choice(rule):
            return "SELECT", self.select_fields(rule)
        if self.single(self.rules[rule].type) is None:
            return self.choice_fields(rule)
        is_map, entries = self.entries(rule)
        if getattr(self.single(self.rules[rule].type), "some", None) is False:
            self.warn(f"{rule}: + (a // b) with other entries: not checked that there is one")
        strict = "strict" in self.option(rule)
        node = self.single(self.rules[rule].type)
        late = any(getattr(e, "items", False) for e in node.groupChoices[0].groupEntries)       # also for something required after an optional item
        result, skipped, absent, flags, before = [], False, False, {}, (None, False)
        others = self.others(rule) if is_map else []
        keys = is_map and (bool(others) or not all(self.small(x[2]) for x in entries))
        guards = []
        for name, c, key, type_, optional, tail, group, guard in entries:
            where = f"{rule}.{name}"
            if strict and (optional or group) and not self.options.get(where, {}).keys() - OF_JSON - {"default"}:
                stop(where, "strict: add a line for this field, with use or skip for example")
            # The first one of an optional group is as an optional item, the next ones are not
            if not is_map and not optional and absent and (id(group) in flags and before != (group, False) or not group):
                late = True
            before, absent = (group, optional), absent or optional or bool(group)
            if type_ is not None and "append" in self.option(where):
                if "stream" in self.option(where):
                    stop(where, "stream: not with append, which is for the encoder only")
                self.append_list(rule, where, c, key, type_, is_map and optional and not group and not guard)
                continue
            if type_ is None:
                opts = self.option(where)
                if opts.keys() - {"name", "use"}:
                    stop(where, "group choice: only name=")
                f = Field(opts.get("name") or c_name(name), "0", self.select_kind(where, name), optional, where=where)
            else:
                f = self.field(where, c_name(c), str(len(key) if keys else key[-1] if is_map else 0), type_, optional)
                if f and keys:
                    f.data = key
            if group:
                flags.setdefault(id(group), (group[0], []))[1].extend([f] if f else [])
            if f and guard:
                guards.append((f, guard))
            if f and tail:
                if f.kind.kind != "LIST" or f.kind.wraps not in ((), (("SEQ", 0),)):
                    stop(where, "repeated items of an array: only max=, or skip at the end")
                f.tail = True
            if f is None:
                skipped = True
            elif skipped and not is_map:
                stop(where, "after a skipped item")
            else:
                result.append(f)
        if len(result) > 32:
            stop(rule, "more than 32 fields")
        if skipped and not result:
            stop(rule, "all the fields are skipped")
        for name, members in flags.values():
            # Without a name: that of its first field which has no flag
            own = [f.name for f in members if not (f.has or "").startswith("has_")]
            for f in members:
                f.group = f"has_{c_name(name) if name else own[0] if own else members[0].name + '_group'}"
        for f, guard in guards:
            if not flags[id(guard)][1]:
                continue            # skipped
            f.guard = flags[id(guard)][1][0].group
            if f.kind.kind == "TYPED" and not f.group:
                stop(f.where, "max: not for an optional typed array inside an optional group")
            if f.default is not None:
                if "default" in self.option(f.where):
                    stop(f.where, "default: not inside an optional group")
                f.default = None    # a has_ flag
        result += others
        names = [n for f in result for n in (f.name, f.has) if n] + list({f.group for f in result if f.group})
        if len(set(names)) != len(names):
            stop(rule, f"two fields with the same C name: use name= ({', '.join(sorted({n for n in names if names.count(n) > 1}))})")
        if not is_map and (late or hasattr(node, "bare") or any(f.tail and (f is not result[-1] or f.kind.bare) for f in result)):
            self.check_sequence(rule, node, skipped)
            for f in result:
                if f.tail:
                    f.tail, f.kind = False, replace(f.kind, bare=True, wraps=())
            return "GROUP" if hasattr(node, "bare") else "SEQ", result
        return "OPEN" if others else "KEYS" if keys else "MAP" if is_map else "TAIL" if result and result[-1].tail else "ARRAY", result

    @staticmethod
    def list_rule(type_):
        """(type of the item, occurrence) of [* x], else (None, None)."""
        t = single(type_)
        entries = t.groupChoices[0].groupEntries if isinstance(t, ast.Array) and len(t.groupChoices) == 1 else []
        e = entries[0] if len(entries) == 1 else None
        if e and not e.key and occurrence(e.occurrence) in ("*", "+", "0*", "1*"):
            return single(e.type), e.occurrence
        return None, None

    def append_list(self, rule, where, c, key, type_, can):
        """List that the encoder adds item by item, after the rest of the map: not in the structure."""
        item, _ = self.list_rule(type_)
        if not can:
            stop(where, "append: only for an optional entry of a map, outside of an optional group")
        if not isinstance(item, ast.Typename) or item.name not in self.rules:
            stop(where, "append: only for a list of a rule, [* rule]")
        # By place: the rules can be parsed twice, see cut()
        lists = self.appends.setdefault(rule, {})
        lists[where] = self.option(where).get("name") or c_name(c), key, item.name
        if len(lists) > 8:
            stop(where, "append: 8 lists of a map at most")

    def stream_list(self, where, type_):
        """List that the decoder reads item by item: not in the structure, as a view. (rule of the items, minimum, maximum) of the CDDL."""
        item, o = self.list_rule(type_)
        if not isinstance(item, ast.Typename) or item.name not in self.rules:
            stop(where, "stream: only for a list of a rule, [* rule]")
        return item.name, o.n, "SIZE_MAX" if o.m == math.inf else o.m

    @staticmethod
    def check_sequence(rule, node, skipped):
        where = f"{rule}: optional or repeated items that are not at the end, or a group"
        if skipped:
            stop(where, "skip is not supported, use raw")
        if getattr(node, "more", False):
            stop(where, "* any is not supported")
        if any(getattr(e, "inside", False) for e in node.groupChoices[0].groupEntries):
            stop(where, "optional inside an optional group is not supported")

    # ---- Structures and tables ----

    def struct(self, rule):
        return f"{self.prefix}_{self.option(rule).get('name') or c_name(rule)}"

    def c_decl(self, f, struct):
        k = f.kind
        comment = f"\t\t// {k.comment}" if k.comment else ""
        if f.is_list:
            # Only the value: no structure for an item
            if k.kind == "LIST" and not k.items[0].has:
                return self.c_decl(replace(k.items[0], name=f"{f.name}[{k.high}]"), struct)
            return f"struct {struct}_{f.name} {f.name}[{k.high}];"
        match k.kind:
            case "UINT" | "INT" | "ENUM" | "MASK":
                return f"{'u' if k.kind in ('UINT', 'MASK') or k.kind == 'ENUM' and k.low >= 0 else ''}int{8 * f.size}_t {f.name};{comment}"
            case "BITS":
                return f"uint{k.bits}_t {f.name};{comment}"
            case "FLOAT" | "HALF" | "NUMF":
                return f"{'double' if k.bits == 64 else 'float'} {f.name};"
            case "TYPED":
                return f"{TYPED[k.tag]} {f.name}[{k.high}];"
            case "BOOL":
                return f"bool {f.name};"
            case "BYTES":
                return f"uint8_t {f.name}[{k.high}];"
            case "CSTR":
                return f"const char *{f.name};"
            case "MSG" | "SELECT" if not k.pointer:
                return f"struct {self.struct(k.rule)} {f.name};"
            case "PTR" | "SELECT":
                return f"const struct {self.struct(k.rule)} *{f.name};"
        return f"struct ucddl_view {f.name};" + (f"\t\t// {k.comment.format(next=f'{struct}_{f.name}')}" if k.comment else "")

    def limits(self, f, struct):
        """Flags, index in the pool."""
        k, flags = f.kind, []
        if k.kind == "TYPED":
            return ["UCDDL_F_DEF"] if f.optional else [], self.lim_index([k.low, k.high, 0, f"offsetof(struct {struct}, {f.name})", k.tag])
        if k.kind == "BITS":
            return ["UCDDL_F_DEF"] if f.optional else [], self.lim_index([k.low, k.high, 0, *k.count])
        if k.kind == "FIXED":
            return [], self.lim_bytes(k.data)
        if k.kind == "MASK":
            if (f.default or 0) & ~k.high or not 0 <= (f.default or 0) <= INT32[1]:
                stop(f.where, "default out of the limits")
            return ["UCDDL_F_DEF"] if f.default is not None else [], self.lim_index([k.high & 2**32 - 1, k.high >> 32, f.default or 0])
        if k.kind in ("FLOAT", "HALF", "NUMF"):
            return self.float_limits(f)
        if f.handler in ("ENUM", "INT64"):
            default = f.default or 0
            if f.default is not None and not (k.low <= default <= k.high and default in (k.values or [default])):
                stop(f.where, "default out of the limits")
            if not INT32[0] <= default <= INT32[1]:
                stop(f.where, "default beyond 32 bits")
            if k.low < INT64[0] or k.high > INT64[1]:
                stop(f.where, "limit beyond 64 bits")
            words = [[v & 2**32 - 1, v >> 32 & 2**32 - 1] for v in (k.low, k.high)]
            values = [k.low, k.high, default, len(k.values), *k.values] if k.values else [*words[0], default, *words[1]]
            return ["UCDDL_F_DEF"] if f.default is not None else [], self.lim_index(values)
        if k.kind not in ("UINT", "INT", "BOOL", "BSTR", "TSTR", "CSTR"):
            return flags, 0
        natural = k.low is None or (k.kind == "UINT" and (k.low, k.high) == (0, 2**(8 * f.size) - 1))
        values = [1, 0] if natural else [k.low, k.high]
        low, high = INT32 if k.kind == "INT" else (0, 2**32 - 1)
        if any(not low <= v <= high for v in values) or not INT32[0] <= (f.default or 0) <= INT32[1]:
            stop(f.where, "limit or default beyond 32 bits")
        if f.default is not None:
            if not natural and k.kind != "BOOL" and not k.low <= f.default <= k.high:
                stop(f.where, "default out of the limits")
            flags.append("UCDDL_F_DEF")
            values.append(f.default)
        return flags, self.lim_index(values)

    @staticmethod
    def float_range(f):
        """Limits of float_order()."""
        k, size = f.kind, f.size
        low, high = -1 << 8 * size - 1, (1 << 8 * size - 1) - 1         # all, also NaN
        if k.low is not None:
            if None in (float_bits(k.low, size), float_bits(k.high, size)):
                stop(f.where, "limit too large for type=f32")
            # Both zeros, or none
            low, high = float_order(k.low or (0.0 if k.above else -0.0), size) + k.above, float_order((-0.0 if k.without else 0.0) if k.high == 0 else k.high, size) - k.without
            if low > high:
                stop(f.where, "no value in the limits")
        return low, high

    def float_limits(self, f):
        k, size = f.kind, f.size
        low, high = self.float_range(f)
        default = 0
        if f.default is not None:
            if (bits := float_bits(f.default, size)) is None or not math.isfinite(f.default) or not low <= float_order(f.default, size) <= high \
                    or k.kind == "HALF" and float_bits(f.default, 2) is None:
                stop(f.where, "default out of the limits")
            default = int.from_bytes(bits, "big", signed=True)
            if not INT32[0] <= default <= INT32[1]:
                stop(f.where, "default of a double: only 0, or use type=f32")
        values = [low, high, default] if size == 4 else [low & 2**32 - 1, low >> 32 & 2**32 - 1, default, high & 2**32 - 1, high >> 32 & 2**32 - 1]
        return ["UCDDL_F_DEF"] if f.default is not None else [], self.lim_index(values)

    def lim_bytes(self, data):
        return self.lim_index([int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)])

    def lim_index(self, values):
        for at in range(len(self.lim)):
            if self.lim[at:at + len(values)] == values:
                return at
        self.lim += values
        return len(self.lim) - len(values)

    def sub_index(self, name):
        if name not in self.sub:
            self.sub.append(name)
        return self.sub.index(name)

    FORMS = {"MAP", "ARRAY", "NE", "OPEN", "CHOICE", "FIRST", "SELECT", "TAIL", "SEQ", "GROUP", "KEYS", "TAG", "CBOR", "INNER", "SOME", "SOFT"}
    POINTERS = {"BSTR", "TSTR", "CSTR", "RAW", "PTR"}

    def handler(self, kind):
        kinds = self.forms if kind in self.FORMS else self.kinds
        if kind not in kinds:
            kinds.append(kind)
        assert len(self.kinds) <= 32        # UCDDL_K_MASK
        return f"K_{kind}"

    def reach(self, rules):
        """These rules and those they use."""
        result, todo = set(), list(rules)
        while todo:
            if (rule := todo.pop()) not in result:
                result.add(rule)
                todo += self.uses(self.parsed[rule][1])
        return result

    def handlers(self, way, rules):
        """Lines of the .c: handlers of one direction, only those that these rules need."""
        used = set()
        for rule in rules:
            form, fields = self.parsed[rule]
            used |= {form, "KEYS" if form == "OPEN" else form} & self.FORMS | set(self.kinds_of(fields)) | ({"SOME"} if self.is_some(rule) else set())
        if not used:
            return []
        names = {"FIRST": "choice", "NUMF": "float"} if way == "enc" else {"NUMF": "number"}
        if {"MAP", "ARRAY"} <= used:
            # One function for both
            names |= {"MAP": "maps", "ARRAY": "arrays"}
        rows = (f"\t[K_{k}] = ucddl_{way}_{names.get(k, k.lower())}," if k in used else f"\t[K_{k}] = NULL,"
                for k in self.kinds + self.forms)
        return [f"static ucddl_{way}_fn *const {way}[] = {{", *rows, "};", ""]

    def table(self, struct, fields, form, n=None, size=None, offsets=True, tag=0):
        """Lines of the .c. offsets False: the structure is the value itself."""
        rows, before = [], []
        # A field inside a tag, a byte string or an optional group: one table for each level, from the inside
        todo = []
        for f in fields:
            names = [f"{struct}_{f.name}_wrap{i}" for i in range(len(f.wraps))]
            for i, (wrap, number) in reversed(list(enumerate(f.wraps))):
                inner = replace(f, key="0", optional=False, group=f.guard if wrap == "GUARD" else None, guard=None,
                                kind=replace(f.kind, null=f.kind.null and wrap == "INNER"))
                todo.append((inner, names[i + 1] if i + 1 < len(names) else None, names[i], wrap, number))
            todo.append((f, names[0] if names else None, None, None, 0))
        for f, wrapped, wrapper, wrap, number in todo:
            k = f.kind
            flags, aux = self.limits(f, struct) if not wrapped else ([], 0)
            if wrapped:
                aux = self.sub_index(f"&{wrapped}")
            elif k.rule:
                aux = self.sub_index(f"&{self.struct(k.rule)}_msg")
            elif f.is_list:
                aux = self.sub_index(f"&{struct}_{f.name}_item")
            kind = " | ".join([self.handler("WRAP" if wrapped else f.handler) if not f.tail and not f.more else "0", *flags, *(["UCDDL_F_GROUP"] if f.group else
                                 [*(["UCDDL_F_DEF"] if f.is_list else []), *(["UCDDL_F_NULL"] if k.null else []), *(["UCDDL_F_OPT"] if f.optional else [])])])
            has = f.group if f.group else None if k.kind == "TYPED" else f.has if not wrapper else next(x.has for x in fields if x.name == f.name)
            # A required view that cannot be null is never absent: NULL is then empty, as its length 0
            view = k.kind in ("BSTR", "TSTR") and not (f.optional or f.group or k.null)
            has = f"offsetof(struct {struct}, {has})" if has else "UCDDL_HAS_PTR" if k.pointer or k.kind in self.POINTERS and not view else "UCDDL_NO_HAS"
            offset = f"offsetof(struct {struct}, {f.has if k.kind == 'TYPED' else f.name})" if offsets and k.kind != "FIXED" else "0"
            key = "1" if k.kind == "SELECT" and form != "ITEM" else f.key       # 2 items
            if wrapper:
                before += [f"static const struct ucddl_field {wrapper}_fields[] = {{",
                           f"\t{{ {key}, {kind}, {has}, {f.size}, {offset}, {aux} }},",
                           *([self.more_row(wrap, number)] if wrap in ("TAG", "NE") else []),
                           *([f"\t{{ 0, 0, 0, 0, sizeof((({'struct ' + struct} *)0)->{f.name}), 0 }},\t\t// size"] if wrap == "SOFT" else []), "};", "",
                           f"static const struct ucddl_msg {wrapper} = {{",
                           f"\t{wrapper}_fields, &tables, 0, 1, UCDDL_MSG_FN + {self.handler('INNER' if wrap == 'GUARD' else wrap)}", "};", ""]
                continue
            rows.append(f"\t{{ {key}, {kind}, {has}, {f.size}, {offset}, {aux} }},")
            for flag in (f.has if k.kind != "TYPED" else None, f.group):
                if flag:
                    rows.append(("assert", f"_Static_assert(offsetof(struct {struct}, {flag}) < UCDDL_HAS_PTR, \"{flag}\");"))
        if form in ("TAG", "NE"):
            rows.append(self.more_row(form, tag))
        if not rows:
            rows.append("\t{ 0 },")
        if form == "OPEN":
            rows.append(f"\t{{ 0, 0, 0, 0, 0, {self.sub_index(f'&{struct}_known')} }},")
        if form == "KEYS":
            data = b"".join(f.data for f in fields)
            rows.append(f"\t{{ 0, 0, 0, 0, 0, {self.lim_bytes(data)} }},\t\t// keys: " + " ".join(f.data.hex() for f in fields))
        asserts = list(dict.fromkeys(r[1] for r in rows if isinstance(r, tuple)))
        rows = [r for r in rows if isinstance(r, str)]
        public = form not in ("ITEM", "PAIR")
        name = struct if public else n[1]
        count = len(fields) if public else n[0]
        form = f"UCDDL_MSG_FN + {self.handler(form)}" if form in self.FORMS else f"UCDDL_MSG_{form}"
        return [LINE, "", *asserts, *([""] if asserts else []), *before,
                f"static const struct ucddl_field {name}_fields[] = {{", *rows, "};", "",
                f"{'' if public else 'static '}const struct ucddl_msg {name}{'_msg' if public else ''} = {{",
                f"\t{name}_fields, &tables, {size or f'sizeof(struct {struct})'}, {count}, {form}", "};", ""]

    def more_row(self, form, number):
        if form == "NE":
            return f"\t{{ 0, 0, 0, {len(number)}, 0, {self.lim_bytes(number)} }},\t\t// not {number.hex()}"
        return f"\t{{ 0, 0, 0, 0, {number & 0xffff}, {number >> 16} }},\t\t// tag {number}"

    def members(self, fields, struct, tab="\t"):
        flags = [flag for f in fields for flag in (f.group, None if f.count else f.has) if flag]
        soft = {f.has for f in fields if f.soft}
        lines = [f"\tuint8_t {flag};\t\t// UCDDL_REFUSED: refused, as absent" if flag in soft else f"\tbool {flag};" for flag in dict.fromkeys(flags)]
        lines += self.counts(fields)
        return lines + [tab + self.c_decl(f, struct) for f in fields if f.kind.kind != "FIXED"] \
            or ([] if any(f.has or f.group for f in fields) else ["\tuint8_t unused;"])

    @staticmethod
    def counts(fields):
        return [f"\t{f.count} {f.has};" for f in fields if f.count]

    def lists(self, fields, struct):
        """Structures and tables of the items of the lists of a structure."""
        h, c = [], []
        for f in fields:
            if not f.is_list:
                continue
            name, items = f"{struct}_{f.name}", f.kind.items
            pair = f.kind.kind == "PAIRS"
            own = pair or bool(items[0].has)
            sub_h, sub_c = self.lists(items, name)
            h += sub_h
            c += sub_c
            if own:
                h += [f"struct {name} {{", *self.members(items, name), "};", ""]
            c += self.table(name, items, "PAIR" if pair else "ITEM", (f.kind.high, f"{name}_item"),
                            None if own else f"sizeof((({'struct ' + struct} *)0)->{f.name}[0])", own)
        return h, c

    def uses(self, fields):
        for f in fields:
            if f.kind.rule:
                yield f.kind.rule
            yield from self.uses(f.kind.items)

    def kinds_of(self, fields):
        for f in fields:
            if not f.tail and not f.more:
                yield f.handler
            if f.wraps:
                yield "WRAP"
            yield from ("INNER" if form == "GUARD" else form for form, _ in f.wraps)
            yield from self.kinds_of(f.kind.items)

    def is_some(self, rule):
        """Map that cannot be empty, without a required field."""
        t = self.single(self.rules[rule].type)
        return getattr(t, "some", False) and all(optional or group for _, _, _, _, optional, _, group, _ in self.entries(rule)[1])

    def parse(self, rule):
        """This rule and those it uses."""
        if rule in self.parsed or rule in self.parsing:
            return
        self.parsing.add(rule)
        form, fields = self.fields(rule)
        for used in self.uses(fields):
            self.parse(used)
        self.parsed[rule] = form, fields

    def parse_all(self, roots):
        self.parsed, self.parsing = {}, set()
        for rule in roots:
            self.parse(rule)
        # Without an array, a map, a tag or a byte string around it
        self.circles({r: {f.kind.rule for f in fields if f.kind.rule and not f.kind.wraps and form in ("FIRST", "GROUP", "INNER")}
                      for r, (form, fields) in self.parsed.items()}, lambda circle: stop(circle[0], "recursive: a choice that contains itself"))

    @staticmethod
    def circles(uses, found):
        """Calls found() for the rules that all need each other, in the order of the CDDL."""
        def reach(rule):
            result, todo = set(), [rule]
            while todo:
                new = uses.get(todo.pop(), set()) - result
                result |= new
                todo += new
            return result
        all_ = {r: reach(r) for r in uses}
        left = [r for r in uses if r in all_[r]]
        while left:
            circle = [r for r in left if r == left[0] or r in all_[left[0]] and left[0] in all_[r]]
            found(circle)
            left = [r for r in left if r not in circle]

    def cut(self, roots):
        """A structure cannot contain itself: in each loop, the first rule of the CDDL is behind a pointer."""
        self.parse_all(roots)
        uses = {r: {rule for rule, pointer in self.links(self.parsed[r][1]) if not pointer} for r in self.rules if r in self.parsed}
        again = True
        while again:
            again = False

            def found(circle):
                nonlocal again
                again = True
                # Rather one that has a header
                first = min(circle, key=lambda r: self.parsed[r][0] == "SELECT" or self.is_items(Kind("MSG", rule=r)))
                for r in circle:
                    if first in uses[r]:
                        self.loops.add((r, first))
                        uses[r] = uses[r] - {first}
            self.circles(uses, found)
        if self.loops:
            self.parse_all(roots)

    def links(self, fields):
        """(rule, is it a pointer) that the structure needs."""
        for f in fields:
            if f.kind.rule:
                yield f.kind.rule, f.kind.pointer or f.kind.kind == "PTR"
            yield from self.links(f.kind.items)

    def message(self, root):
        """A structure comes after those inside it. One behind a pointer can be anywhere."""
        todo = [root]
        while todo:
            self.structure(todo.pop(0), todo)

    def structure(self, rule, later):
        if rule in self.done:
            return
        self.done[rule] = None
        form, fields = self.parsed[rule]
        for used, pointer in self.links(fields):
            if pointer:
                later.append(used)
            else:
                self.structure(used, later)
        if form == "FIRST":
            self.check_first(rule, fields)
        if form in ("SEQ", "GROUP"):
            for f in fields:
                f.key = str((min(self.least_field(f), 255) - 1) & 255)
            if form == "SEQ" or "root" in self.option(rule) or hasattr(self.single(self.rules[rule].type), "alone"):
                self.check_items(fields)
        for f in self.lists_of(fields):
            if f.kind.bare and f.kind.wraps:
                self.check_items([replace(f, kind=replace(f.kind, wraps=()))])
        s = self.struct(rule)
        union = form in ("CHOICE", "FIRST", "SELECT")
        items_h, items_c = self.lists(fields, s)

        h = [LINE, f"// {rule}", "", *items_h, f"struct {s} {{"]
        if union:
            h.append("\tuint8_t type;\t\t// " + {"CHOICE": "enum ucbor_type", "FIRST": "", "SELECT": "or UCDDL_UNKNOWN. "}[form])
            if form != "CHOICE":
                h[-1] += ", ".join(f"{f.key}: {'nothing' if f.kind.kind == 'FIXED' else f.name}" for f in fields)
        counts = self.counts(fields) if union else self.members(fields, s)
        if union:
            values = [f for f in fields if f.kind.kind != "FIXED"]
            h += counts
            if values:
                h += ["\tunion {", *("\t\t" + self.c_decl(f, s) for f in values), "\t};"]
        else:
            h += counts
        h += ["};", "", *self.limit_lines(rule, fields, s), f"extern const struct ucddl_msg {s}_msg;", ""]
        del self.done[rule]         # after those it uses
        c = []
        if form == "OPEN":
            c = self.table(s, [f for f in fields if not f.more], "KEYS")
            c = [x.replace(f"{s}_fields", f"{s}_known_fields").replace(f"const struct ucddl_msg {s}_msg =", f"static const struct ucddl_msg {s}_known =") for x in c]
        c += self.table(s, [f for f in fields if f.more or form != "OPEN"], form, tag=self.tags.get(rule, 0))
        if self.is_some(rule):
            # Another message around it
            at = c.index(f"const struct ucddl_msg {s}_msg = {{")
            c[at] = f"static const struct ucddl_msg {s}_some = {{"
            c += [f"static const struct ucddl_field {s}_some_fields[] = {{", f"\t{{ 0, 0, 0, 0, 0, {self.sub_index(f'&{s}_some')} }},", "};", "",
                  f"const struct ucddl_msg {s}_msg = {{", f"\t{s}_some_fields, &tables, sizeof(struct {s}), 1, UCDDL_MSG_FN + {self.handler('SOME')}", "};", ""]
        self.done[rule] = h, items_c + c

    def limit_lines(self, rule, fields, s):
        """Option limits: a #define for each limit that the CDDL gives to a field, or to the values of a list."""
        if "limits" not in self.option(rule):
            return []
        lines = []
        for f in fields:
            k, name = f.kind, f"{s}_{f.name}".upper()
            if f.is_list and k.kind == "LIST" and not k.items[0].has:
                f = k.items[0]
                k = f.kind
            if k.kind in ("UINT", "INT") and k.low is not None:
                bits = 8 * f.size
                if (k.low, k.high) != ((0, 2**bits - 1) if k.kind == "UINT" else (-2**(bits - 1), 2**(bits - 1) - 1)):
                    lines += [f"#define {name}_{m}\t" + (f"({x})" if (x := self.d_int(v))[0] == "-" else x) for m, v in (("MIN", k.low), ("MAX", k.high))]
            elif k.kind in ("BSTR", "TSTR", "CSTR", "BYTES") and k.low is not None:
                sizes = [("SIZE", k.high)] if k.low == k.high else [("SIZE_MIN", k.low), ("SIZE_MAX", k.high)]
                lines += [f"#define {name}_{m}\t{v}" for m, v in sizes]
        if not lines:
            stop(rule, "limits: no field with limits")
        return [*lines, ""]

    def append_code(self, direct):
        """_enc_begin(), _add() and _enc_end() of the lists with append. In the .h of the root, returns the C."""
        c = []
        enc = (lambda x, v: f"{x}_enc(e, {v})") if direct else (lambda x, v: f"ucddl_enc(e, &{x}_msg, {v})")
        for rule, lists in self.appends.items():
            for where, (_, _, item) in lists.items():
                for r in (rule, item):
                    if self.option(r).get("root") != "enc":
                        stop(where, f"append: {r} must be a root=enc")
                if self.tags.get(rule):
                    stop(where, "append: not for a root with a tag")
            s = self.struct(rule)
            names = ", ".join(f"_{name}_add()" for name, _, _ in lists.values())
            begin = f"bool {s}_enc_begin(struct ucbor_enc *e, const struct {s} *s, struct ucddl_list *l)"
            end = f"bool {s}_enc_end(struct ucbor_enc *e, struct ucddl_list *l)"
            h = ["", f"// Lists item by item. _enc_begin(), {names} until false, then _enc_end()"
                 + (": one list after the other, the items of a list together" if len(lists) > 1 else ""), ""]
            h += sorted({f"struct {self.struct(item)};" for _, _, item in lists.values()}) + ["", f"{begin};"]
            c += [begin, "{", "\tsize_t map = e->len;", "", f"\treturn ucddl_list_begin(l, map, {enc(s, 's')});", "}", ""]
            for n, (name, key, item) in enumerate(lists.values()):
                i = self.struct(item)
                add = f"bool {s}_{name}_add(struct ucbor_enc *e, struct ucddl_list *l, const struct {i} *item)"
                h.append(f"{add};")
                c += [add, "{", f"\tstatic const uint8_t key[] = {{ {', '.join(f'0x{b:02x}' for b in key)} }};", "",
                      f"\treturn ucddl_list_add(e, l, {n}, key, sizeof(key)) && ucddl_list_added(e, l, {enc(i, 'item')});", "}", ""]
            self.done[rule][0][-1:-1] = [*h, f"{end};"]
            c += [end, "{", "\treturn ucddl_list_end(e, l);", "}", ""]
        return c

    def stream_code(self, direct):
        """_dec_begin(), _next() and _dec_end() of the lists with stream. In the .h of the root, returns the C."""
        c = []
        whole = (lambda x: f"{x}_dec(d, s)") if direct else (lambda x: f"ucddl_dec(d, &{x}_msg, s)")
        one = (lambda x: f"{x}_dec(&sub, item)") if direct else (lambda x: f"ucddl_dec(&sub, &{x}_msg, item)")
        for rule, lists in self.streams.items():
            s = self.struct(rule)
            # The map and the rule of the items must be roots of the decoder, which has a function for each
            for r in [rule, *(item for _, item, _, _ in lists.values())]:
                if self.option(r).get("root") not in ("", "dec"):
                    stop(rule, f"stream: {r} must be a root, or a root=dec")
            begin = f"bool {s}_dec_begin(struct ucbor_dec *d, struct {s} *s, struct ucddl_iter *it)"
            end = f"bool {s}_dec_end(struct ucbor_dec *d, struct ucddl_iter *it)"
            h = ["", "// List item by item: _dec_begin(), _next() until false, then _dec_end()"
                 + (". One iterator for each list, from it" if len(lists) > 1 else ""), ""]
            h += sorted({f"struct {self.struct(item)};" for _, item, _, _ in lists.values()})
            h.append(f"{begin};")
            # An iterator for each list, by its place: the first one is it[0]
            opened = [f"\t\t&& (ucddl_iter_open(&it[{n}], d, &s->{name}, {least}, {most}), ucbor_dec_ok(d))"
                      for n, (name, _, least, most) in enumerate(lists.values())]
            c += [begin, "{", f"\treturn {whole(s)}", *(line + ";" * (n == len(opened) - 1) for n, line in enumerate(opened)), "}", ""]
            for name, item, _, _ in lists.values():
                i = self.struct(item)
                nxt = f"bool {s}_{name}_next(struct ucbor_dec *d, struct ucddl_iter *it, struct {i} *item)"
                h.append(f"{nxt};")
                c += [nxt, "{", "\tstruct ucbor_dec sub;", "",
                      f"\treturn ucddl_iter_next(d, it, &sub) && ucddl_iter_dec(d, it, &sub, {one(i)});", "}", ""]
            h.append(f"{end};")
            c += [end, "{", f"\treturn ucddl_iter_end(d, it, {len(lists)});", "}", ""]
            self.done[rule][0][-1:-1] = h
        return c

    # ---- Direct code: ucbor calls instead of tables (--direct) ----
    # A value is written with its C expression v, and has: that of its flag or count, or None.
    # A field is written as the rows that table() makes for it, from the outside: the field, then one row for each tag, byte string,
    # .ne, optional group or array around its value. Each row is encoded and decoded as enc_field() and dec_field() do.
    # Where the decoder tries a field and goes back if it does not fit, the code is "exact": what a failed try writes is what the
    # tables write, as it stays in the structure.

    DIRECT = {"UINT", "INT", "INT64", "BOOL", "ENUM", "FIXED", "BSTR", "TSTR", "MSG", "BYTES", "CSTR", "MASK", "BITS", "LIST", "RAW", "REPEAT",
              "FLOAT", "HALF", "NUMF", "TYPED", "PTR"}
    D_FORMS = {"MAP", "ARRAY", "INNER", "TAG", "CBOR", "NE", "CHOICE", "FIRST", "SELECT", "TAIL", "KEYS", "SEQ", "GROUP", "OPEN"}
    D_WRAPS = {"TAG", "CBOR", "NE", "SEQ", "GUARD", "INNER", "SOFT"}
    # ucbor_dec_key() checks the keys seen twice if this number of keys of the file need it or more: it costs as much as 4 checks in
    # the code of each key, on the M0+
    D_ONCE = 5
    D_PEEK = 4          # alternatives from which d_peek() is smaller
    D_FIXED = 4         # different fixed values of one byte to decode from which ucbor_dec_fixed() is smaller than their own code
    D_HELPERS = ("INSERT", "CBOR_ENC", "SEQ_ENC", "ROOM", "BITS_ENC", "BITS_DEC", "BITS_DEC_LEAN", "ORDER32", "ORDER64", "MAP_KEY")

    MAP_KEY = r"""// The key of a map entry. UINT32_MAX for any other key: the caller skips the value
static uint32_t map_key(struct ucbor_dec *d)
{
	if (ucbor_dec_type(d) != UCBOR_UINT) {
		ucbor_dec_skip(d);
		return UINT32_MAX;
	}

	uint64_t k = ucbor_dec_u64(d);

	return k < UINT32_MAX ? (uint32_t)k : UINT32_MAX;
}
"""

    ORDER32 = r"""// The bits of a float in the order of its value, except that the negative ones are reversed
static int32_t order32(float v)
{
	int32_t i;

	memcpy(&i, &v, sizeof(i));

	return i < 0 ? i ^ INT32_MAX : i;
}
"""

    ORDER64 = r"""// The bits of a double in the order of its value, except that the negative ones are reversed
static int64_t order64(double v)
{
	int64_t i;

	memcpy(&i, &v, sizeof(i));

	return i < 0 ? i ^ INT64_MAX : i;
}
"""

    INSERT = r"""// Adds head before what was encoded since at
static bool insert(struct ucbor_enc *e, size_t at, const uint8_t *head, size_t n)
{
	size_t len = e->len - at;

	ucbor_enc_raw(e, head, n);
	if (!ucbor_enc_ok(e))
		return false;

	// Without memmove(): it is not always linked
	for (size_t i = len; i-- > 0;)
		e->buf[at + n + i] = e->buf[at + i];
	for (size_t i = 0; i < n; i++)
		e->buf[at + i] = head[i];

	return true;
}
"""

    CBOR_ENC = r"""// Puts what was encoded since at in a byte string
static bool enc_cbor(struct ucbor_enc *e, size_t at)
{
	uint8_t          head[9];
	struct ucbor_enc h;
	size_t           len = e->len - at;

	if (!ucbor_enc_ok(e))
		return false;

	// The data does not fit in head: only the length of its header
	ucbor_enc_init(&h, head, sizeof(head));
	ucbor_enc_bstr(&h, e->buf + at, len);

	return insert(e, at, head, h.len - len);
}
"""

    SEQ_ENC = r"""// Puts what was encoded since at in an array: its items are counted
static bool enc_seq(struct ucbor_enc *e, size_t at)
{
	uint8_t          head[9];
	struct ucbor_enc h;
	struct ucbor_dec d;
	size_t           n = 0;

	if (!ucbor_enc_ok(e))
		return false;

	ucbor_dec_init(&d, e->buf + at, e->len - at);
	for (; d.p < d.end && ucbor_dec_ok(&d); n++)
		ucbor_dec_skip(&d);

	// A raw item with an indefinite length cannot be counted
	if (!ucbor_dec_ok(&d))
		return false;

	ucbor_enc_init(&h, head, sizeof(head));
	ucbor_enc_array(&h, n);

	return insert(e, at, head, h.len);
}
"""

    ROOM = r"""// Is there an item for an optional field, after the items that the next fields need?
static bool room(const struct ucbor_dec *d, uint16_t need)
{
	struct ucbor_dec next = *d;

	for (; need > 0 && ucbor_dec_ok(&next); need--)
		ucbor_dec_skip(&next);

	return ucbor_dec_ok(&next) && next.p < next.end;
}
"""

    BITS_ENC = r"""static bool enc_bits(struct ucbor_enc *e, uint64_t bits, uint8_t low, uint8_t high, uint32_t min, uint32_t max)
{
	uint8_t n = 0;

	for (uint64_t v = bits; v != 0; v &= v - 1)
		n++;

	if (n < min || n > max)
		return false;

	ucbor_enc_array(e, n);

	for (uint8_t i = 0; bits != 0; i++, bits >>= 1) {
		if (!(bits & 1))
			continue;
		if (i < low || i > high)
			return false;
		ucbor_enc_uint(e, i);
	}

	return true;
}
"""

    BITS_DEC = r"""static uint64_t dec_bits(struct ucbor_dec *d, uint8_t low, uint8_t high, uint32_t min, uint32_t max)
{
	uint64_t bits = 0;
	size_t   n    = ucbor_dec_array(d);

	if (n < min || n > max)
		ucbor_dec_fail(d);

	for (; n > 0 && ucbor_dec_ok(d); n--) {
		uint32_t v = ucbor_dec_u32(d, high);

		if (v < low)
			ucbor_dec_fail(d);
		bits |= (uint64_t)1 << v;
	}

	ucbor_dec_close(d);

	return bits;
}
"""

    # --lean: the same, without what only refuses the message
    BITS_DEC_LEAN = r"""static uint64_t dec_bits_lean(struct ucbor_dec *d, uint8_t low, uint8_t high, uint32_t min, uint32_t max)
{
	uint64_t bits = 0;
	size_t   n    = ucbor_dec_array(d);

	if (n < min || n > max)
		ucbor_dec_fail(d);

	for (; n > 0; n--) {
		uint32_t v = ucbor_dec_u32(d, high);

		if (v < low)
			ucbor_dec_fail(d);
		bits |= (uint64_t)1 << v;
	}

	return bits;
}
"""

    def d_check(self, rule):
        """Stops for what --direct cannot do yet."""
        form, fields = self.parsed[rule]
        if form not in self.D_FORMS:
            stop(rule, f"--direct: form {form} not supported yet")
        if len(fields) > 32:
            stop(rule, "--direct: more than 32 fields")
        for i, f in enumerate(fields):
            self.d_check_field(f, rule, form in ("ARRAY", "TAIL"), form == "TAIL" and i == len(fields) - 1, form == "OPEN")

    def d_check_field(self, f, rule, in_array, tail=False, more=False):
        k, what = f.kind, None
        if f.handler not in self.DIRECT:
            what = f.handler
        elif f.more and not more or f.tail != tail or any(form not in self.D_WRAPS for form, _ in f.wraps):
            what = "this place of the field"
        elif f.optional and k.null:
            what = "optional and null"
        elif k.null and f.default is not None:
            what = "null with a default"
        elif in_array and f.key != "0":
            what = "array item with others"
        if what:
            stop(f.where or rule, f"--direct: {what} not supported yet")
        for item in k.items:
            self.d_check_field(item, rule, False)

    def d_type(self, f):
        """Limits of the type in C."""
        k, bits = f.kind, 8 * f.size
        if k.kind == "INT" or k.kind == "ENUM" and k.low < 0:
            return -(1 << bits - 1), (1 << bits - 1) - 1
        return 0, (1 << bits) - 1

    @staticmethod
    def d_int(v, signed=False):
        """C literal."""
        v = int(v)
        if v == INT32[0]:
            return "INT32_MIN"
        if v == INT64[0]:
            return "INT64_MIN"
        if INT32[0] <= v <= INT32[1]:
            return str(v)
        if 0 <= v < 2**32 and not signed:
            return f"{v}U"
        return f"INT64_C({v})" if v < 0 or signed else f"UINT64_C({v})"

    @staticmethod
    def d_unused(form, fields):
        """s is not read: only fixed values."""
        return form not in ("CHOICE", "FIRST", "SELECT") and all(f.kind.kind == "FIXED" and not f.has and not f.group for f in fields)

    @staticmethod
    def d_paren(x):
        return f"({x})" if " " in x else x

    def d_not(self, test):
        for a, b in ((" != NULL", " == NULL"), (" != 0", " == 0")):
            if test.endswith(a):
                return test[:-len(a)] + b
        return f"!{self.d_paren(test)}"

    @staticmethod
    def d_tab(lines, n=1):
        return ["\t" * n + line if line else line for line in lines]

    def d_var(self, name):
        """A name of C that no other block of the file has."""
        self.d_n += 1
        return f"{name}{self.d_n}"

    @staticmethod
    def d_at(base, f):
        """v and has of a field of the structure at base, as s->."""
        return base + f.name, base + f.has if f.has else None

    def d_items(self, f, v, i):
        """v and has of each field of item i of a list."""
        items = f.kind.items
        if f.kind.kind == "PAIRS" or items[0].has:
            return [(x, *self.d_at(f"{v}[{i}].", x)) for x in items]
        return [(items[0], f"{v}[{i}]", None)]

    def d_rows(self, f, own, base):
        """Rows of the field, as table() makes them, from the outside: (field of the level, wrap around the next row or None, flags,
        has, kind of has: flag, count, ptr or None)."""
        levels = [f] + [replace(f, key="0", optional=False, group=f.guard if form == "GUARD" else None, guard=None,
                                kind=replace(f.kind, null=f.kind.null and form == "INNER")) for form, _ in f.wraps]
        rows = []
        for i, x in enumerate(levels):
            k, inner = x.kind, i == len(levels) - 1
            # Flags of limits(), only for the value itself
            flags = {"DEF"} if inner and (x.default is not None or x.optional and k.kind in ("BITS", "TYPED")) else set()
            if x.group:
                flags |= {"OPT", "NULL"}
            else:
                flags |= {"DEF"} if x.is_list else set()
                flags |= {"NULL"} if k.null else set()
                flags |= {"OPT"} if x.optional else set()
            name = x.group or (None if k.kind == "TYPED" else f.has)
            view = k.kind in ("BSTR", "TSTR") and not (x.optional or x.group or k.null)
            if name:
                has, how = (own, "count" if f.count else "flag") if name == f.has else (base + name, "flag")
            else:
                # A typed array: its count is the value that has_value() compares
                has, how = own if k.kind == "TYPED" else None, "ptr" if k.pointer or k.kind in self.POINTERS and not view else None
            rows.append((x, None if inner else f.wraps[i], flags, has, how))
        return rows

    def d_has_value(self, row, v):
        """C: the row has a value, as has_value(). None: always."""
        x, _, flags, has, how = row
        if how == "flag":
            return has
        if how == "count":
            return f"{has} != 0"
        if how == "ptr":
            return f"{v}.p != NULL" if x.kind.kind in ("BSTR", "TSTR", "RAW") else f"{v} != NULL"
        if "DEF" not in flags:
            return None
        if x.kind.kind == "TYPED":
            return f"{has} != 0"
        if x.kind.kind in ("FLOAT", "HALF", "NUMF"):
            # The bits, as memcmp()
            return f"{self.d_order(x, v)} != {self.d_int(float_order(x.default, x.size), x.size == 8)}"
        return f"{v} != {self.d_int(x.default)}"

    def d_order(self, f, v):
        self.d_need.add(f"ORDER{8 * f.size}")
        return f"order{8 * f.size}({v})"

    def d_default(self, f):
        """C of the default value, None if all its bits are 0."""
        if f.kind.kind == "TYPED":
            return None
        if f.kind.kind in ("FLOAT", "HALF", "NUMF"):
            bits = float_bits(0.0 if f.default is None else f.default, f.size)
            return None if not any(bits) else struct.unpack(">f" if f.size == 4 else ">d", bits)[0].hex() + "f" * (f.size == 4)
        return self.d_int(f.default) if f.default else None

    def d_written(self, row, v):
        """C: written in a map or a group, as written(). None: always."""
        return self.d_has_value(row, v) if "OPT" in row[2] else None

    def d_bad(self, f, v):
        """Conditions in C for a value out of its limits, None for an enum with gaps."""
        k = f.kind
        match f.handler:
            case "BOOL":
                return [] if k.low is None or k.low != k.high else [f"!{v}" if k.low else v]
            case "BSTR" | "TSTR":
                low, high, top = k.low, k.high, None
                v += ".len"
            case "CSTR":
                low, high, top = k.low, k.high, None
            case "ENUM":
                if sorted(k.values) != list(range(k.low, k.high + 1)):
                    return None
                low, high, top = k.low, k.high, self.d_type(f)
            case "UINT" if k.low is None or (k.low, k.high) == (0, 2**(8 * f.size) - 1):
                return []
            case "UINT" | "INT" | "INT64":
                low, high, top = k.low, k.high, self.d_type(f)
            case "FLOAT" | "NUMF":
                low, high = self.float_range(f)
                top = -1 << 8 * f.size - 1, (1 << 8 * f.size - 1) - 1
                if top == (low, high):
                    return []
                v = self.d_order(f, v)
            case "TYPED":
                low, high, top = k.low, k.high, (0, 65535)
            case _:
                return []
        if low is None:
            return []
        signed = bool(top) and top[0] < 0
        bad = [f"{v} < {self.d_int(low, signed)}"] if low > (top[0] if top else 0) else []
        return bad + ([f"{v} > {self.d_int(high, signed)}"] if not top or high < top[1] else [])

    # ---- Encoder ----

    def d_enc_value(self, f, v, has, depth, bare=False):
        """Lines that encode the value, with its limits."""
        k, lines = f.kind, []
        # Without the limits, only what keeps the encoder in the memory of the structure is checked: the counts
        bad = self.d_bad(f, has if f.handler == "TYPED" else v) if self.d_limits or f.handler == "TYPED" else []
        if bad is None:
            lines += [f"switch ({v}) {{", *(f"case {self.d_int(x)}:" for x in sorted(k.values)), "\tbreak;", "default:", "\treturn false;", "}"]
        elif bad and f.handler != "CSTR":
            lines += [f"if ({' || '.join(bad)})", "\treturn false;"]
        match f.handler:
            case "UINT":
                lines.append(f"ucbor_enc_uint(e, {v});")
            case "INT" | "ENUM":
                lines.append(f"ucbor_enc_int(e, {v});")
            case "INT64":
                lines.append(f"ucbor_enc_{'uint' if k.kind == 'UINT' else 'int'}(e, {v});")
            case "BOOL":
                lines.append(f"ucbor_enc_bool(e, {v});")
            case "FIXED":
                lines.append(self.d_enc_raw(k.data))
            case "BSTR":
                lines.append(f"ucbor_enc_bstr(e, {v}.p, {v}.len);")
            case "TSTR":
                lines.append(f"ucbor_enc_tstr_n(e, (const char *){v}.p, {v}.len);")
            case "BYTES":
                lines.append(f"ucbor_enc_bstr(e, {v}, {f.size});")
            case "RAW":
                lines += [f"if ({v}.len == 0)", "\treturn false;", f"ucbor_enc_raw(e, {v}.p, {v}.len);"]
            case "CSTR":
                bad = self.d_bad(f, "len") if self.d_limits else []
                if bad:
                    lines += ["{", f"\tsize_t len = strlen({v});", "", f"\tif ({' || '.join(bad)})", "\t\treturn false;",
                              f"\tucbor_enc_tstr_n(e, {v}, len);", "}"]
                else:
                    lines.append(f"ucbor_enc_tstr(e, {v});")
            case "MASK":
                if self.d_limits:
                    lines += [f"if (({v} & ~(uint64_t){self.d_int(k.high)}) != 0)", "\treturn false;"]
                lines.append(f"ucbor_enc_uint(e, {v});")
            case "BITS":
                self.d_need.add("BITS_ENC")
                lines += [f"if (!enc_bits(e, {v}, {k.low}, {k.high}, {k.count[0]}U, {k.count[1]}U))", "\treturn false;"]
            case "MSG":
                lines += [f"if (!enc_{self.struct(k.rule)}(e, &{v}))", "\treturn false;"]
            case "PTR":
                lines += [f"if (!enc_{self.struct(k.rule)}(e, {v}))", "\treturn false;"]
            case "FLOAT" | "NUMF":
                lines.append(f"ucbor_enc_f{8 * f.size}(e, {v});")
            case "HALF":
                lines += [f"if (!ucbor_enc_f16(e, {v}))", "\treturn false;"]
            case "TYPED":
                shift = self.typed_size(k.tag).bit_length() - 1
                lines += [f"ucbor_enc_tag(e, {k.tag});", f"ucbor_enc_bstr(e, (const uint8_t *){v}, (size_t){has}{f' << {shift}' if shift else ''});"]
            case "LIST" | "REPEAT":
                i = f"i{depth}"
                bad = [f"{has} < {k.low}"] * (k.low > 0) + [f"{has} > {k.high}"] * (k.high < 255)
                head = [] if bare or f.handler == "REPEAT" else [f"ucbor_enc_{'map' if k.kind == 'PAIRS' else 'array'}(e, {has});"]
                lines += [*([f"if ({' || '.join(bad)})", "\treturn false;"] if bad else []), *head, f"for (uint8_t {i} = 0; {i} < {has}; {i}++) {{"]
                for item, iv, ihas in self.d_items(f, v, i):
                    lines += self.d_tab(self.d_enc_field(item, iv, ihas, depth + 1))
                lines.append("}")
        return lines

    def d_enc_wrap(self, wrap, inner, count=None):
        """Lines of a tag, a byte string, .ne or an array around inner. count: C of the number of items of the array, if it is known
        before them."""
        form, number = wrap
        if form in ("GUARD", "INNER"):
            return inner
        if form == "TAG":
            return [f"ucbor_enc_tag(e, {self.d_int(number)});", *inner]
        if form == "SEQ" and count is not None and not self.d_lean:
            # Not with --lean: after an error, what was written is the same as with the tables, which count the items after them
            return [f"ucbor_enc_array(e, {count});", *inner]
        at = self.d_var("at")
        if form in ("CBOR", "SEQ"):
            self.d_need |= {"INSERT", f"{form}_ENC"}
            end = f"if (!enc_{form.lower()}(e, {at}))"
        else:
            n = len(number)
            end = f'if (!ucbor_enc_ok(e) || (e->len - {at} == {n} && memcmp(e->buf + {at}, "{c_text(number)}", {n}) == 0))'
        return ["{", f"\tsize_t {at} = e->len;", "", *self.d_tab(inner), f"\t{end}", "\t\treturn false;", "}"]

    def d_enc_row(self, rows, i, v, own, depth, checked=False):
        """enc_field() of the row. checked: its value is known to be there."""
        x, wrap, flags, _, _ = rows[i]
        count = self.d_count(rows[-1][0], own) if wrap and wrap[0] == "SEQ" else None
        body = self.d_enc_wrap(wrap, self.d_enc_row(rows, i + 1, v, own, depth), count) if wrap else self.d_enc_value(x, v, own, depth)
        test = None if "DEF" in flags or checked else self.d_has_value(rows[i], v)
        if test is None:
            return body
        if "NULL" in flags and "OPT" not in flags:
            return [f"if ({self.d_not(test)})", "\tucbor_enc_null(e);", "else {", *self.d_tab(body), "}"]
        return [f"if ({self.d_not(test)})", "\treturn false;", *body]

    def d_enc_field(self, f, v, own, depth=0, base="s->", checked=False):
        return self.d_enc_row(self.d_rows(f, own, base), 0, v, own, depth, checked)

    def d_wraps(self, rule):
        """Tag, byte string or .ne of a root that is a value."""
        form = self.parsed[rule][0]
        return (form, self.tags[rule]) if form in ("TAG", "CBOR", "NE") else None

    @staticmethod
    def d_more(f):
        """Items of an array after the first one of the field: a group choice has 2, as in table()."""
        return 1 if f.kind.kind == "SELECT" else int(f.key)

    def d_pos(self, fields):
        """Position of each item of an array, and the count after the last one."""
        pos = [0]
        for f in fields:
            pos.append(pos[-1] + 1 + self.d_more(f))
        return pos

    def d_enc_map(self, rule, fields, more=()):
        """Lines of a map. more: lists of the other entries, after the fields."""
        rows = [self.d_rows(f, self.d_at("s->", f)[1], "s->") for f in fields]
        at = [self.d_at("s->", f) for f in fields]
        known = [self.d_written(r[0], v) for r, (v, _) in zip(rows, at)]
        # The first fields, the same in each alternative of a choice: by the shared functions
        share = self.d_shared.get(rule)
        common = share["enc"] if share else 0
        own_known = known[common:]
        count = " + ".join([str(own_known.count(None))] * (None in own_known) + ([f"cnt_{share['name']}(s)"] if common else [])
                           + [self.d_paren(w) for w in own_known if w] + [f"s->{f.name}_n" for f in more])
        lines = []
        if self.is_some(rule):
            lines += [f"\tif (({count or 0}) == 0)", "\t\treturn false;", ""]
        lines += [f"\tucbor_enc_map(e, {count or 0});", ""]
        if common:
            lines += [f"\tif (!enc_{share['name']}(e, s))", "\t\treturn false;"]
        for f, r, (v, own), w in list(zip(fields, rows, at, known))[common:]:
            lines += self.d_tab(self.d_enc_entry(f, r, v, own, w))
        for f in more:
            lines += self.d_tab(self.d_enc_value(f, *self.d_at("s->", f), 0, bare=True))
        return lines

    @staticmethod
    def d_enc_raw(data):
        """Bytes already encoded."""
        return f"ucbor_enc_byte(e, {data[0]:#04x});" if len(data) == 1 else f'ucbor_enc_raw(e, "{c_text(data)}", {len(data)});'

    def d_enc_entry(self, f, r, v, own, w):
        """Key and value of a field of a map. w: the field is written if this C condition is true, None: always."""
        key = self.d_enc_raw(f.data) if f.data else f"ucbor_enc_uint(e, {f.key});"
        if w:
            return [f"if ({w}) {{", f"\t{key}", *self.d_tab(self.d_enc_row(r, 0, v, own, 0, True)), "}"]
        return [key, *self.d_enc_row(r, 0, v, own, 0)]

    def d_items_n(self, f):
        """Number of items that the field always writes in an array, None if it depends on the values."""
        k = f.kind
        if f.optional or f.group or f.guard or f.repeat or f.handler in ("RAW", "PTR") or k.kind == "SELECT":
            return None
        if self.d_raw(f):
            # The program writes it: it can have any number of items, which the tables count
            return None
        if f.handler != "MSG" or k.wraps:
            return 1
        form, fields = self.parsed[k.rule]
        if form == "GROUP":
            n = [self.d_items_n(x) for x in fields]
            return None if None in n else sum(n)
        if form in ("CHOICE", "FIRST", "INNER"):
            # The same number in each alternative
            n = {self.d_items_n(replace(x, optional=False)) for x in fields}
            return n.pop() if len(n) == 1 else None
        return 1 if form in ("MAP", "KEYS", "OPEN", "ARRAY", "TAIL", "SEQ", "TAG", "CBOR", "NE") else None

    def d_raw(self, f, seen=()):
        """The field has a raw value, or one of those it contains."""
        k = f.kind
        if f.handler == "RAW":
            return True
        if k.rule in self.parsed and k.rule not in seen and any(self.d_raw(x, (*seen, k.rule)) for x in self.parsed[k.rule][1]):
            return True
        return any(self.d_raw(x, seen) for x in k.items)

    def d_count(self, f, own):
        """C of the number of items that a list without its own array writes, None if they have to be counted after."""
        n = self.d_items_n(f.kind.items[-1]) if f.handler == "REPEAT" else None
        return None if n is None else own if n == 1 else f"{own} * {n}"

    def d_count_group(self, fields):
        """C of the number of items of the fields of a group, None if they have to be counted after."""
        fixed, terms = 0, []
        for f in fields:
            v, own = self.d_at("s->", f)
            if f.repeat:
                terms.append(self.d_count(f, own))
                continue
            n = self.d_items_n(replace(f, optional=False, group=None, guard=None))
            w = self.d_written(self.d_rows(f, own, "s->")[0], v)
            if n is None or (w is None and (f.optional or f.group or f.guard)):
                return None
            if w:
                terms.append(self.d_paren(w) if n == 1 else f"{self.d_paren(w)} * {n}")
            else:
                fixed += n
        if None in terms:
            return None
        return " + ".join([str(fixed)] * (fixed > 0 or not terms) + terms)

    def d_enc_group(self, fields):
        """Items of the fields, without a header."""
        lines = []
        for f in fields:
            v, own = self.d_at("s->", f)
            rows = self.d_rows(f, own, "s->")
            w = self.d_written(rows[0], v)
            field = self.d_enc_row(rows, 0, v, own, 0, bool(w))
            lines += [f"if ({w}) {{", *self.d_tab(field), "}"] if w else field
        return lines

    def d_enc(self, rule):
        form, fields = self.parsed[rule]
        s = self.struct(rule)
        lines = [f"static bool enc_{s}(struct ucbor_enc *e, const struct {s} *s)", "{", *(["\t(void)s;", ""] if self.d_unused(form, fields) else [])]
        at = [self.d_at("s->", f) for f in fields]
        if form in ("INNER", "TAG", "CBOR", "NE"):
            field = self.d_enc_field(fields[0], *at[0])
            lines += self.d_tab(self.d_enc_wrap(self.d_wraps(rule), field) if form != "INNER" else field)
        elif form in ("CHOICE", "FIRST", "SELECT"):
            lines += [*(["\tucbor_enc_uint(e, s->type);"] if form == "SELECT" else []), "\tswitch (s->type) {"]
            for f, (v, has) in zip(fields, at):
                lines += [f"\tcase {f.key}:", *self.d_tab(self.d_enc_field(f, v, has), 2), "\t\tbreak;"]
            lines += ["\tdefault:", "\t\treturn false;", "\t}"]
        elif form in ("MAP", "KEYS"):
            lines += self.d_enc_map(rule, fields)
        elif form == "OPEN":
            lines += self.d_enc_map(rule, [f for f in fields if not f.more], [f for f in fields if f.more])
        elif form == "GROUP":
            lines += self.d_tab(self.d_enc_group(fields))
        elif form == "SEQ":
            lines += self.d_tab(self.d_enc_wrap(("SEQ", 0), self.d_enc_group(fields), self.d_count_group(fields)))
        elif form == "TAIL":
            *others, last = fields
            count = self.d_pos(others)[-1]
            lines += [f"\tucbor_enc_array(e, {at[-1][1]}{f' + {count}' if count else ''});"]
            for f, (v, has) in zip(others, at):
                lines += self.d_tab(self.d_enc_field(f, v, has))
            lines += self.d_tab(self.d_enc_value(last, *at[-1], 0, bare=True))
        else:
            pos = self.d_pos(fields)
            rows = [self.d_rows(f, has, "s->") for f, (_, has) in zip(fields, at)]
            last = max((i + 1 for i, r in enumerate(rows) if "OPT" not in r[0][2]), default=0)
            if last < len(fields):
                lines += [f"\tuint8_t n = {pos[last]};", ""]
                for i in range(last, len(fields)):
                    lines += [f"\tif ({self.d_written(rows[i][0], at[i][0]) or 1})", f"\t\tn = {pos[i + 1]};"]
                lines += ["", "\tucbor_enc_array(e, n);"]
            else:
                lines.append(f"\tucbor_enc_array(e, {pos[last]});")
            for i, (r, (v, own)) in enumerate(zip(rows, at)):
                field = self.d_enc_row(r, 0, v, own, 0)
                lines += self.d_tab(field) if i < last else [f"\tif (n > {pos[i]}) {{", *self.d_tab(field, 2), "\t}"]
        return [*lines, "", "\treturn true;", "}", ""]

    # ---- Decoder ----

    def d_dec_value(self, f, v, has, depth, bare=False):
        k, lines = f.kind, []
        ranges = self.d_ranges
        low, high = (k.low, k.high) if k.low is not None else self.d_type(f) if f.handler in ("UINT", "INT", "INT64", "ENUM") else (None, None)
        if not ranges and f.handler in ("UINT", "INT", "INT64", "ENUM"):
            low, high = self.d_type(f)          # only what fits in C
        match f.handler:
            case "UINT" if f.size == 8:
                lines.append(f"{v} = ucbor_dec_u64(d);")
            case "UINT" if self.d_exact:
                # As the tables: the value is written even if it is too large
                top = min(high, self.d_type(f)[1])
                bad = [f"x > {self.d_int(top)}"] + ([f"x < {self.d_int(low)}"] if low else [])
                lines += ["{", "\tuint64_t x = ucbor_dec_u64(d);", "", f"\tif ({' || '.join(bad)})", "\t\tucbor_dec_fail(d);",
                          f"\t{v} = ({self.d_ctype(f)})x;", "}"]
                low = None
            case "UINT":
                lines.append(f"{v} = ucbor_dec_u32(d, {self.d_int(min(high, self.d_type(f)[1]))});")
            case "INT" | "ENUM" if self.d_wide:
                # Only ucbor_dec_i64() linked
                lines.append(f"{v} = ucbor_dec_i64(d, {self.d_int(max(low, INT32[0]))}, {self.d_int(min(high, INT32[1]))});")
            case "INT" | "ENUM":
                lines.append(f"{v} = ucbor_dec_i32(d, {self.d_int(max(low, INT32[0]))}, {self.d_int(min(high, INT32[1]))});")
            case "INT64":
                self.d_i64 = True
                lines.append(f"{v} = ucbor_dec_i64(d, {self.d_int(max(low, INT64[0]), True)}, {self.d_int(min(high, INT64[1]), True)});")
            case "BOOL":
                lines.append(f"{v} = ucbor_dec_bool(d);")
            case "BSTR":
                lines.append(f"{v}.p = ucbor_dec_bstr(d, &{v}.len);")
            case "TSTR":
                lines.append(f"{v}.p = (const uint8_t *)ucbor_dec_tstr(d, &{v}.len);")
            case "FIXED" if self.d_fixed_fn:
                lines.append(f'ucbor_dec_fixed(d, "{c_text(k.data)}", {len(k.data)});')
            case "FIXED":
                n = len(k.data)
                # The same code for the same value is merged by the compiler. One of several bytes links memcmp(), which
                # ucbor_dec_fixed() does not need
                self.d_fixed.add(k.data)
                lines += ["{", "\tconst uint8_t *p = d->p;", "", "\tucbor_dec_skip(d);",
                          f'\tif (!ucbor_dec_ok(d) || d->p - p != {n} || memcmp(p, "{c_text(k.data)}", {n}) != 0)', "\t\tucbor_dec_fail(d);", "}"]
            case "BYTES":
                lines += ["{", "\tsize_t         len;", "\tconst uint8_t *b = ucbor_dec_bstr(d, &len);", "",
                          f"\tif (b != NULL && len == {f.size})", f"\t\tmemcpy({v}, b, {f.size});", "\telse", "\t\tucbor_dec_fail(d);", "}"]
            case "RAW":
                lines += [f"{v}.p = d->p;", "ucbor_dec_skip(d);", f"{v}.len = (size_t)(d->p - {v}.p);"]
            case "MASK":
                if ranges:
                    lines += ["{", "\tuint64_t m = ucbor_dec_u64(d);", "", f"\tif ((m & ~(uint64_t){self.d_int(k.high)}) != 0)", "\t\tucbor_dec_fail(d);",
                              f"\t{v} = m;", "}"]
                else:
                    lines.append(f"{v} = ucbor_dec_u64(d);")
            case "BITS":
                lean = "_lean" if self.d_loose else ""
                self.d_need.add("BITS_DEC" + lean.upper())
                lines.append(f"{v} = dec_bits{lean}(d, {k.low}, {k.high}, {k.count[0]}U, {k.count[1]}U);")
            case "MSG":
                if self.d_exact:
                    # The tables clear it first, and it can have values of a try that failed: a key that is a choice, tried for each entry
                    self.d_tried.add(k.rule)
                    lines.append(f"memset(&{v}, 0, sizeof({v}));")
                lines.append(f"dec_{self.struct(k.rule)}(d, &{v});")
            case "PTR":
                # In the memory of ucbor_dec_mem(), as ucddl_dec_ptr(). What an error leaves there stays after a choice or a try: exact
                self.d_tried.add(k.rule)
                s = self.struct(k.rule)
                lines += ["{", "\tsize_t pad = -(uintptr_t)d->mem & 7;", "",
                          f"\tif (d->depth == 0 || (size_t)(d->mem_end - d->mem) < pad + sizeof(struct {s})) {{", "\t\tucbor_dec_fail(d);", "\t} else {",
                          f"\t\tstruct {s} *p = (void *)(d->mem + pad);", "", f"\t\t{v} = p;", f"\t\td->mem = (uint8_t *)p + sizeof(*p);",
                          "\t\tmemset(p, 0, sizeof(*p));", "\t\td->depth--;", f"\t\tdec_{s}(d, p);", "\t\td->depth++;", "\t}", "}"]
            case "FLOAT":
                lines.append(f"{v} = ucbor_dec_f{8 * f.size}(d);")
            case "NUMF":
                lines.append(f"{v} = ucbor_dec_num_f{8 * f.size}(d);")
            case "HALF":
                lines.append(f"{v} = ucbor_dec_f16(d);")
            case "TYPED":
                shift = self.typed_size(k.tag).bit_length() - 1
                n = f"len >> {shift}" if shift else "len"
                bad = [f"!ucbor_dec_ok(d)", *([f"len & {(1 << shift) - 1}"] if shift else []), *self.d_bad(f, n)]
                lines += ["{", "\tsize_t len;", "", f"\tif (ucbor_dec_tag(d) != {k.tag})", "\t\tucbor_dec_fail(d);", "",
                          "\tconst uint8_t *b = ucbor_dec_bstr(d, &len);", "", f"\tif ({' || '.join(bad)}) {{", "\t\tucbor_dec_fail(d);", "\t} else {",
                          f"\t\tmemcpy({v}, b, len);", f"\t\t{has} = (uint16_t)({n});", "\t}", "}"]
            case "LIST":
                n, i = f"n{depth}", f"i{depth}"
                lines += ["{", f"\tsize_t {n} = {'n' if bare else 'ucbor_dec_map(d)' if k.kind == 'PAIRS' else 'ucbor_dec_array(d)'};", "",
                          f"\tif ({f'{n} < {k.low} || ' if k.low else ''}{n} > {k.high}) {{", "\t\tucbor_dec_fail(d);", f"\t\t{n} = 0;", "\t}",
                          f"\t{has} = (uint8_t){n};", f"\tfor (size_t {i} = 0; {i} < {n} && ucbor_dec_ok(d); {i}++) {{"]
                for item, iv, ihas in self.d_items(f, v, i):
                    lines += self.d_tab(self.d_dec_field(item, iv, ihas, depth + 1), 2)
                lines += ["\t}", *([] if self.d_loose else ["\tucbor_dec_close(d);"]), "}"]
            case "REPEAT":
                # Items as long as they fit
                i, start = f"i{depth}", self.d_var("start")
                exact, self.d_exact = self.d_exact, True
                item = [x for item, iv, ihas in self.d_items(f, v, i) for x in self.d_dec_field(item, iv, ihas, depth + 1)]
                self.d_exact = exact
                lines += ["{", f"\tuint8_t {i} = 0;", "", f"\twhile ({i} < {k.high} && d->p < d->end && ucbor_dec_ok(d)) {{",
                          f"\t\tconst struct ucbor_dec {start} = *d;", "", *self.d_tab(item, 2),
                          "\t\tif (!ucbor_dec_ok(d)) {", f"\t\t\t*d = {start};", "\t\t\tbreak;", "\t\t}", f"\t\t{i}++;", "\t}", "",
                          *([f"\tif ({i} < {k.low})", "\t\tucbor_dec_fail(d);"] if k.low else []), f"\t{has} = {i};", "}"]
        bad = self.d_bad(f, v) if ranges else []
        if bad is None:
            lines += [f"switch ({v}) {{", *(f"case {self.d_int(x)}:" for x in sorted(k.values)), "\tbreak;", "default:", "\tucbor_dec_fail(d);", "}"]
        elif f.handler in ("BOOL", "BSTR", "TSTR", "FLOAT", "NUMF") and bad:
            lines += [f"if ({' || '.join(bad)})", "\tucbor_dec_fail(d);"]
        elif f.handler == "UINT" and f.size < 8 and low is not None and low > 0:
            lines += [f"if ({v} < {self.d_int(low)})", "\tucbor_dec_fail(d);"]
        return lines

    @staticmethod
    def d_ctype(f):
        return f"uint{8 * f.size}_t"

    def d_inside(self, item, setup, inner, after):
        """Lines that decode inner with d pointing to item, another decoder."""
        top = self.d_var("top")
        return [f"struct ucbor_dec {item} = *d, *{top} = d;", "", *setup, f"d = &{item};", *inner, f"d = {top};", *after]

    def d_dec_wrap(self, wrap, inner):
        """Lines of a tag, a byte string, .ne or an array around inner."""
        form, number = wrap
        if form in ("GUARD", "INNER"):
            return inner
        if form == "TAG":
            return [f"if (ucbor_dec_tag(d) != {self.d_int(number)})", "\tucbor_dec_fail(d);", *inner]
        if form == "NE":
            return [f'if (ucbor_dec_same(d, "{c_text(number)}", {len(number)}))', "\tucbor_dec_fail(d);", *inner]
        if form == "SEQ":
            # The items of the array, in their own decoder
            items = self.d_var("items")
            body = self.d_inside(items, [], inner, [f"d->mem = {items}.mem;", f"if (!ucbor_dec_done(&{items}))", "\tucbor_dec_fail(d);"])
            return ["{", *self.d_tab(body[:2]), "\tucbor_dec_skip(d);", "\tif (ucbor_dec_ok(d)) {", f"\t\t{items}.end = d->p;", f"\t\tucbor_dec_array(&{items});",
                    f"\t\tif ({items}.open > d->open)", f"\t\t\t{items}.end--;\t\t// break", *self.d_tab(body[2:], 2), "\t}", "}"]
        # The value is decoded from the byte string
        item, b, n = self.d_var("item"), self.d_var("b"), self.d_var("len")
        body = self.d_inside(item, [f"{item}.p    = {b};", f"{item}.end  = {b} + {n};", f"{item}.open = 0;"], inner,
                             [f"d->mem = {item}.mem;", f"if (!ucbor_dec_done(&{item}))", "\tucbor_dec_fail(d);"])
        return ["{", f"\tsize_t         {n};", f"\tconst uint8_t *{b} = ucbor_dec_bstr(d, &{n});", "", f"\tif ({b} != NULL) {{", *self.d_tab(body, 2), "\t}", "}"]

    def d_dec_soft(self, inner, v, has):
        """Lines of a soft field: inner in its own decoder. Refused, it is as absent, and has says it."""
        item, top = self.d_var("item"), self.d_var("top")
        return ["{", f"\tstruct ucbor_dec {item} = *d, *{top} = d;", "", "\tucbor_dec_skip(d);", "\tif (ucbor_dec_ok(d)) {",
                f"\t\t{item}.end = d->p;", f"\t\td = &{item};", *self.d_tab(inner, 2), f"\t\td = {top};",
                f"\t\tif (ucbor_dec_ok(&{item})) {{", f"\t\t\td->mem = {item}.mem;", "\t\t} else {",
                f"\t\t\tmemset(&{v}, 0, sizeof({v}));", f"\t\t\t{has} = UCDDL_REFUSED;", "\t\t}", "\t}", "}"]

    def d_dec_row(self, rows, i, v, own, depth):
        """dec_field() of the row."""
        x, wrap, flags, has, how = rows[i]
        if wrap and wrap[0] == "SOFT":
            body = self.d_dec_soft(self.d_dec_row(rows, i + 1, v, own, depth), v, has)
        else:
            body = self.d_dec_wrap(wrap, self.d_dec_row(rows, i + 1, v, own, depth)) if wrap else self.d_dec_value(x, v, own, depth)
        body = [f"{has} = true;"] * (how == "flag") + body
        if "NULL" in flags and "OPT" not in flags:
            return ["if (ucbor_dec_type(d) == UCBOR_NULL) {", "\tucbor_dec_null(d);", "} else {", *self.d_tab(body), "}"]
        return body

    def d_dec_field(self, f, v, own, depth=0, base="s->"):
        return self.d_dec_row(self.d_rows(f, own, base), 0, v, own, depth)

    def d_reset(self, row, v):
        """What the tables clear after a try that failed."""
        x, _, _, has, how = row
        if how in ("flag", "count"):
            return [f"{has} = 0;"]
        if how == "ptr":
            return [f"{v}.p = NULL;" if x.kind.kind in ("BSTR", "TSTR", "RAW") else f"{v} = NULL;"]
        return []

    def d_absent(self, fields, rows, unseen, tried=()):
        """dec_absent(): the fields that were not there. unseen(i): C condition. tried: fields with a value of a try that failed."""
        lines = []
        for i, (f, r) in enumerate(zip(fields, rows)):
            flags = r[0][2]
            if "OPT" not in flags:
                continue        # by the caller
            if "NULL" in flags:
                lines += [f"if ({unseen(i)} && {r[0][3]})", "\tucbor_dec_fail(d);"]
            elif "DEF" in flags and r[0][4] is None and ((value := self.d_default(f)) or i in tried):
                lines += [f"if ({unseen(i)})", f"\ts->{f.has if f.kind.kind == 'TYPED' else f.name} = {value or 0};"]
        return lines

    def d_dec_group(self, fields):
        """Items of the fields, without a header."""
        rows = [self.d_rows(f, self.d_at("s->", f)[1], "s->") for f in fields]
        opt = [i for i, r in enumerate(rows) if "OPT" in r[0][2]]
        absent = self.d_absent(fields, rows, lambda i: f"!(seen & {1 << i:#x}U)", opt)
        lines = ["uint32_t seen = 0;", ""] if absent else []
        for i, (f, r) in enumerate(zip(fields, rows)):
            v, own = self.d_at("s->", f)
            bit = [f"seen |= {1 << i:#x}U;"] if absent else []
            if i not in opt:
                lines += self.d_dec_row(r, 0, v, own, 0)
                continue
            first = not (f.group and i and fields[i - 1].group == f.group)
            if not first:
                # The first field of an optional group decides for the others
                lines += [f"if (s->{f.group}) {{", *self.d_tab(self.d_dec_row(r, 0, v, own, 0)), *self.d_tab(bit), "}"]
                continue
            need = sum((int(g.key) + 1) & 255 for g, rg in zip(fields[i + 1:], rows[i + 1:]) if "OPT" not in rg[0][2])
            self.d_need.add("ROOM")
            start = self.d_var("start")
            exact, self.d_exact = self.d_exact, True
            field = self.d_dec_row(r, 0, v, own, 0)
            self.d_exact = exact
            lines += [f"if (room(d, {need})) {{", f"\tconst struct ucbor_dec {start} = *d;", "", *self.d_tab(field), "\tif (!ucbor_dec_ok(d)) {",
                      f"\t\t*d = {start};", *self.d_tab(self.d_reset(r[0], v), 2), *(["\t} else {", *self.d_tab(bit, 2)] if bit else []), "\t}", "}"]
        return lines + absent

    def d_keys(self, fields, item):
        """C: the next item of item is the key of one of the fields."""
        return " || ".join(f'ucbor_dec_same({item}, "{c_text(f.data)}", {len(f.data)})' for f in fields) or "false"

    def d_map_keys(self, rule, fields, rows):
        """How d_dec_map() reads the keys. plain[i]: the code of field i does not use seen."""
        form = self.parsed[rule][0]
        loose = self.d_loose
        # Keys read once, then a switch: unsigned keys of 32 bits with ucbor_dec_key(), integer keys of 32 bits with ucbor_dec_ikey()
        keys = [int(f.key) for f in fields] if form == "MAP" else [int_key(f.data) for f in fields]
        if form == "MAP" and all(k < 2**32 - 1 for k in keys):
            way, base = "uint", 0
        elif form == "KEYS" and fields and all(k is not None and -2**31 < k < 2**31 for k in keys):
            # The most keys in the 32 bits from base
            way, base = "int", max(sorted(keys), key=lambda b: sum(0 <= k - b < 32 for k in keys))
        else:
            way, base = None, 0
        # ucbor_dec_key() checks the keys of the 32 bits from base seen twice: their bit in seen is that of the key. The other fields
        # take the bits left. Not where a failed try can go on, to be safe: the tables stop at once there, ucbor_dec_key() lets the code
        # of the key run.
        checked = sum(1 << k - base for k in keys if 0 <= k - base < 32) if way and not loose and not self.d_exact else 0
        known = checked if self.d_once else 0
        free = (b for b in range(32) if not known >> b & 1)
        bits = [1 << k - base if 0 <= k - base < 32 and known >> k - base & 1 else 1 << next(free) for k in keys] if known else [1 << i for i in range(len(fields))]
        required = sum(b for b, r in zip(bits, rows) if "OPT" not in r[0][2])
        # Without the check of the keys seen twice, only for the required fields and the defaults
        used = set()
        self.d_absent(fields, rows, lambda i: used.add(i) or "")
        needed = required | sum(1 << i for i in used)
        seen = bool(fields) and (not loose or needed) or way == "uint" and self.d_once or way == "int"
        twice, mark = [], []
        for i, k in enumerate(keys):
            helped = known & bits[i] and 0 <= k - base < 32 and bits[i] == 1 << k - base
            twice.append(not loose and not helped)
            mark.append(seen and not helped and (not loose or needed >> i & 1))
        plain = [not x and not y for x, y in zip(twice, mark)]
        return dict(way=way, base=base, keys=keys, checked=checked, known=known, bits=bits, required=required, seen=seen, twice=twice, mark=mark,
                    plain=plain)

    def d_dec_map(self, rule, fields):
        form = self.parsed[rule][0]
        rows = [self.d_rows(f, self.d_at("s->", f)[1], "s->") for f in fields]
        loose = self.d_loose
        m = self.d_map_keys(rule, fields, rows)
        way, keys, known, bits, required, seen = m["way"], m["keys"], m["known"], m["bits"], m["required"], m["seen"]
        self.d_checked += bin(m["checked"]).count("1")
        # The first fields, the same in each alternative of a choice: by the shared function, which gets the key
        share = self.d_shared.get(rule)
        common = share["dec"] if share else 0
        absent = self.d_absent(fields, rows, lambda i: f"!(seen & {bits[i]:#x}U)")
        lines = []
        if self.is_some(rule):
            lines += ["\t{", "\t\tstruct ucbor_dec start = *d;", "", "\t\tif (ucbor_dec_map(&start) == 0)", "\t\t\tucbor_dec_fail(d);", "\t}", ""]
        lines += [*(["\tuint32_t seen = 0;"] if seen else []), "\tsize_t   n    = ucbor_dec_map(d);", "",
                  f"\tfor (; n > 0{'' if loose else ' && ucbor_dec_ok(d)'}; n--) {{"]
        if way == "int":
            call = f"ucbor_dec_ikey(d, &seen, {known:#x}U, {m['base']})"
        elif way and self.d_once:
            call = f"ucbor_dec_key(d, &seen, {known:#x}U)"
        elif way:
            # One function for the keys of every map, in 32 bits
            self.d_need.add("MAP_KEY")
            call = "map_key(d)"
        if common:
            lines += [f"\t\t{'int32_t' if way == 'int' else 'uint32_t'} k = {call};", "", "\t\tswitch (k) {"]
        elif way:
            lines.append(f"\t\tswitch ({call}) {{")
        elif form == "MAP":
            lines += ["\t\tif (ucbor_dec_type(d) != UCBOR_UINT) {", "\t\t\tucbor_dec_skip(d);", "\t\t\tucbor_dec_skip(d);", "\t\t\tcontinue;", "\t\t}", "",
                      "\t\tswitch (ucbor_dec_u64(d)) {"]
        for i, (f, r) in enumerate(zip(fields, rows)):
            if i < common:
                continue
            bit = f"{bits[i]:#x}U"
            twice = [f"\t\t\tif (seen & {bit}) {{", "\t\t\t\tucbor_dec_fail(d);", "\t\t\t\treturn;", "\t\t\t}"] if m["twice"][i] else []
            body = [*twice, *([f"\t\t\tseen |= {bit};"] if m["mark"][i] else []), *self.d_tab(self.d_dec_row(r, 0, *self.d_at("s->", f), 0), 3)]
            if form == "MAP" or way:
                lines += [f"\t\tcase {keys[i]}:", *body, "\t\t\tbreak;"]
            else:
                lines += [f'\t\t{"} else " if i else ""}if (ucbor_dec_same(d, "{c_text(f.data)}", {len(f.data)})) {{', "\t\t\tucbor_dec_skip(d);", *body]
        if common:
            lines += ["\t\tdefault:", f"\t\t\tdec_{share['name']}(d, k, s);", "\t\t}"]
        elif form == "MAP" or way:
            lines += ["\t\tdefault:", "\t\t\tucbor_dec_skip(d);", "\t\t}"]
        elif fields:
            lines += ["\t\t} else {", "\t\t\tucbor_dec_skip(d);", "\t\t\tucbor_dec_skip(d);", "\t\t}"]
        else:
            lines += ["\t\tucbor_dec_skip(d);", "\t\tucbor_dec_skip(d);"]
        lines += ["\t}", *([] if loose else ["", "\tucbor_dec_close(d);"])]
        if required:
            lines += [f"\tif ((seen & {required:#x}U) != {required:#x}U)", "\t\tucbor_dec_fail(d);"]
        return lines + self.d_tab(absent)

    # ---- Fields shared by the alternatives of a choice ----

    D_SHARE = 2         # the least number of fields to share

    def d_flags(self, rule):
        self.d_exact = rule in self.d_tried
        self.d_relaxed = rule not in self.d_strict
        self.d_in_soft = rule in self.d_soft

    @staticmethod
    def d_decls(lines):
        """Name: (type, dimensions) of the members of a structure."""
        found = {}
        for line in lines:
            if m := re.match(r"\t(.*?[\s*])(\w+)((?:\[[^\]]*\])*);", line):
                found[m[2]] = (m[1].strip(), m[3])
        return found

    def d_parts(self, rule, way):
        """The code of each field of a map, for the encoder or the decoder, and the members it uses: what decides if a field can be
        shared. None after the first field that cannot."""
        fields = self.parsed[rule][1]
        self.d_flags(rule)
        rows = [self.d_rows(f, self.d_at("s->", f)[1], "s->") for f in fields]
        decls = self.d_decls(self.members(fields, self.struct(rule)))
        m = self.d_map_keys(rule, fields, rows) if way == "dec" else None
        parts, n, need = [], self.d_n, set(self.d_need)
        for i, (f, r) in enumerate(zip(fields, rows)):
            self.d_n = 0
            v, own = self.d_at("s->", f)
            if way == "enc":
                w = self.d_written(r[0], v)
                code = (w is None, *self.d_enc_entry(f, r, v, own, w))
            elif m["way"] and m["plain"][i]:
                code = (m["way"], m["keys"][i], *self.d_dec_row(r, 0, v, own, 0))
            else:
                break
            used = sorted(set(re.findall(r"\bs->(\w+)", "\n".join(map(str, code)))))
            if any(u not in decls for u in used):
                break
            parts.append((code, tuple((u, decls[u]) for u in used)))
        self.d_n, self.d_need = n, need
        return parts

    def d_share(self, ways):
        """The first fields that the maps of the alternatives of a choice have in common: code of the encoder and of the decoder
        shared."""
        self.d_shared, self.d_groups = {}, []
        names = {self.struct(r) for r in self.done}
        for rule in self.done:
            form, fields = self.parsed[rule]
            if form not in ("CHOICE", "FIRST", "SELECT"):
                continue
            alts = [f.kind.rule for f in fields if f.kind.kind == "MSG" and not f.kind.pointer]
            alts = list(dict.fromkeys(a for a in alts if self.parsed[a][0] in ("MAP", "KEYS") and a not in self.d_shared))
            if len(alts) < 2:
                continue
            # Alternatives whose structure does not start as that of the first one, up to the last member shared, are left out
            while len(alts) >= 2:
                group, used = self.d_common(alts, ways)
                first = self.members(self.parsed[alts[0]][1], self.struct(alts[0]))
                last = max((i for i, line in enumerate(first) if set(self.d_decls([line])) & used), default=-1)
                keep = [a for a in alts if self.members(self.parsed[a][1], self.struct(a))[:last + 1] == first[:last + 1]]
                if keep == alts:
                    break
                alts = keep
            if len(alts) < 2 or not group["enc"] and not group["dec"]:
                continue
            name = f"{self.struct(rule)}_shared"
            while name in names:
                name += "_"
            names.add(name)
            group["name"] = name
            self.d_groups.append(group)
            for a in alts:
                self.d_shared[a] = group

    def d_common(self, alts, ways):
        """Number of fields shared by the alternatives for the encoder and for the decoder, and the members that they use."""
        group, used = {"alts": alts}, set()
        for way in ("enc", "dec"):
            n = 0
            if all(a in ways[way] for a in alts):
                parts = [self.d_parts(a, way) for a in alts]
                while all(n < len(p) for p in parts) and all(p[n] == parts[0][n] for p in parts):
                    n += 1
            group[way] = n if n >= self.D_SHARE else 0
            used |= {u for _, members in parts[0][:group[way]] for u, _ in members} if group[way] else set()
        return group, used

    def d_offsets(self, lines, rule, const):
        """The code of the fields of the alternative rule, for any alternative: the members through their offset."""
        s0 = self.struct(rule)
        decls = self.d_decls(self.members(self.parsed[rule][1], s0))
        used = sorted(set(re.findall(r"\bs->(\w+)", "\n".join(lines))))
        c, ptr = ("const ", "const ") if const else ("", "")
        top = []
        for u in used:
            ctype, dims = decls[u]
            name = f"(*m_{u}){dims}" if dims else f"*m_{u}"
            ctype = f"{ctype} const" if const and ctype.endswith("*") else f"{c}{ctype}"
            # An array of const is not a const type before C23: a cast for it
            cast = f"({ctype} (*){dims})" if dims and const else ""
            top.append(f"{ctype} {name} = {cast}({c}void *)(({c}uint8_t *)s + offsetof(struct {s0}, {u}));")
        out = []
        for line in lines:
            line = re.sub(r"&s->(\w+)(?![\w.\[])", r"m_\1", line)
            line = re.sub(r"\bs->(\w+)\.", r"m_\1->", line)
            line = re.sub(r"\bs->(\w+)(?=\[|->)", r"(*m_\1)", line)
            line = re.sub(r"\(s->(\w+)\)", r"(*m_\1)", line)
            out.append(re.sub(r"\bs->(\w+)", r"*m_\1", line))
        return top, out, used

    def d_shared_code(self, group, ways):
        """Static asserts and functions of the shared fields of a choice."""
        alts, name = group["alts"], group["name"]
        rule = alts[0]
        fields = self.parsed[rule][1]
        rows = [self.d_rows(f, self.d_at("s->", f)[1], "s->") for f in fields]
        used, c = set(), []
        if group["enc"]:
            self.d_flags(rule)
            body, terms = [], []
            for f, r in list(zip(fields, rows))[:group["enc"]]:
                v, own = self.d_at("s->", f)
                w = self.d_written(r[0], v)
                terms.append(self.d_paren(w) if w else None)
                body += self.d_enc_entry(f, r, v, own, w)
            count = " + ".join([str(terms.count(None))] * (None in terms) + [w for w in terms if w])
            top, out, u = self.d_offsets([count], rule, True)
            used |= set(u)
            c += [f"static size_t cnt_{name}(const void *s)", "{", *self.d_tab(top), *([""] if top else []), f"\treturn {out[0]};", "}", ""]
            top, out, u = self.d_offsets(body, rule, True)
            used |= set(u)
            c += [f"static bool enc_{name}(struct ucbor_enc *e, const void *s)", "{", *self.d_tab(top), *([""] if top else []), *self.d_tab(out), "",
                  "\treturn true;", "}", ""]
        if group["dec"]:
            self.d_flags(rule)
            m = self.d_map_keys(rule, fields, rows)
            body = ["switch (k) {"]
            for i, (f, r) in enumerate(list(zip(fields, rows))[:group["dec"]]):
                body += [f"case {m['keys'][i]}:", *self.d_tab(self.d_dec_row(r, 0, *self.d_at("s->", f), 0)), "\tbreak;"]
            body += ["default:", "\tucbor_dec_skip(d);", "}"]
            top, out, u = self.d_offsets(body, rule, False)
            used |= set(u)
            c += [f"static void dec_{name}(struct ucbor_dec *d, {'int32_t' if m['way'] == 'int' else 'uint32_t'} k, void *s)", "{", *self.d_tab(top),
                  *([""] if top else []), *self.d_tab(out), "}", ""]
        s0 = self.struct(rule)
        asserts = []
        for a in alts[1:]:
            same = [f"offsetof(struct {s0}, {u}) == offsetof(struct {self.struct(a)}, {u})" for u in sorted(used)]
            asserts += [f"_Static_assert({same[0]}", *(f"\t\t\t   && {x}" for x in same[1:])]
            asserts[-1] += f', "{a}: shared fields not at the same place as in {rule}");'
        return [f"// The first fields of {', '.join(alts)}", "", *asserts, *([""] if asserts else []), *c]

    def d_dec_others(self, rule, known, more):
        """Second reading of the map: the entries that are not known go to the lists."""
        again = self.d_var("again")
        found, full = self.d_var("found"), self.d_var("full")
        entry = [f"bool {found} = false, {full} = false;", ""]
        for j, f in enumerate(more):
            v, own = self.d_at("s->", f)
            (key, kv, khas), (value, vv, vhas) = self.d_items(f, v, own)
            types = int(value.key)
            start = self.d_var("start")
            exact, self.d_exact = self.d_exact, True
            try_key = self.d_dec_field(key, kv, khas, 1)
            self.d_exact = exact
            # No place to try the key: it only needs the right type to be refused, if no other list takes it
            lines = [f"if ({own} == {f.kind.high}) {{", f"\t{full} |= ({types:#x}U >> ucbor_dec_type(d) & 1) != 0;", "} else {",
                     f"\tconst struct ucbor_dec {start} = *d;", "", *self.d_tab(try_key), "\tif (ucbor_dec_ok(d)) {",
                     *self.d_tab(self.d_dec_field(value, vv, vhas, 1), 2), f"\t\t{own}++;", f"\t\t{found} = true;", "\t} else {", f"\t\t*d = {start};", "\t}", "}"]
            entry += lines if not j else [f"if (!{found}) {{", *self.d_tab(lines), "}"]
        entry += [f"if (!{found} && {full})", "\tucbor_dec_fail(d);"]
        loop = ["for (size_t n = ucbor_dec_map(d); n > 0 && ucbor_dec_ok(d); n--) {",
                f"\tif ({self.d_keys(known, 'd')}) {{", "\t\tucbor_dec_skip(d);", "\t\tucbor_dec_skip(d);", "\t\tcontinue;", "\t}", "",
                *self.d_tab(entry), "", f"\tif (!{found}) {{", "\t\tucbor_dec_skip(d);", "\t\tucbor_dec_skip(d);", "\t}", "}"]
        least = [x for f in more if f.kind.low for x in (f"if (s->{f.name}_n < {f.kind.low})", "\tucbor_dec_fail(d);")]
        body = self.d_inside(again, [f"{again}.mem = d->mem;"], loop, [*least, f"d->mem = {again}.mem;", f"if (!ucbor_dec_ok(&{again}))", "\tucbor_dec_fail(d);"])
        return body

    def d_dec(self, rule):
        form, fields = self.parsed[rule]
        s = self.struct(rule)
        self.d_flags(rule)
        lines = [f"static void dec_{s}(struct ucbor_dec *d, struct {s} *s)", "{", *(["\t(void)s;", ""] if self.d_unused(form, fields) else [])]
        at = [self.d_at("s->", f) for f in fields]
        if form in ("INNER", "TAG", "CBOR", "NE"):
            field = self.d_dec_field(fields[0], *at[0])
            lines += self.d_tab(self.d_dec_wrap(self.d_wraps(rule), field) if form != "INNER" else field)
        elif form == "CHOICE":
            lines += ["\ts->type = (uint8_t)ucbor_dec_type(d);", "\tswitch (s->type) {"]
            for f, (v, has) in zip(fields, at):
                lines += [f"\tcase {f.key}:", *self.d_tab(self.d_dec_field(f, v, has), 2), "\t\tbreak;"]
            lines += ["\tdefault:", "\t\tucbor_dec_fail(d);", "\t}"]
        elif form == "FIRST" and (peek := self.d_peek(fields)):
            # Only the alternative whose fixed value is there can fit. If it does not, the last one fails as in the tables, which try
            # all of them: the same error, at the same place
            setup, value, cases = peek
            lines += ["\tconst struct ucbor_dec start = *d;", "\tstruct ucbor_dec       peek  = *d;", "", *self.d_tab(setup), f"\tswitch ({value}) {{"]
            for f, (v, has), case in list(zip(fields, at, cases))[:-1]:
                lines += [f"\tcase {case}:", *([f"\t\ts->type = {f.key};"] if f.key != "0" else []), *self.d_tab(self.d_dec_field(f, v, has), 2),
                          "\t\tif (ucbor_dec_ok(d))", "\t\t\treturn;", "\t\tbreak;"]
            f, (v, has) = fields[-1], at[-1]
            lines += ["\t}", "", "\t*d = start;", "\tmemset(s, 0, sizeof(*s));", f"\ts->type = {f.key};", *self.d_tab(self.d_dec_field(f, v, has))]
        elif form == "FIRST":
            # The first one that fits. Nothing of a try that failed is left, as in the tables.
            lines += ["\tconst struct ucbor_dec start = *d;", ""]
            for i, (f, (v, has)) in enumerate(zip(fields, at)):
                if i:
                    lines += ["", "\t*d = start;", "\tmemset(s, 0, sizeof(*s));"]
                lines += [*([f"\ts->type = {f.key};"] if f.key != "0" else []), *self.d_tab(self.d_dec_field(f, v, has))]
                if i < len(fields) - 1:
                    lines += ["\tif (ucbor_dec_ok(d))", "\t\treturn;"]
        elif form == "SELECT":
            # The content in its own decoder: a wrong one does not stop the message
            lines += ["\tuint64_t         key  = ucbor_dec_u64(d);", "\tstruct ucbor_dec item = *d, *top = d;", "", "\tucbor_dec_skip(d);",
                      "\tif (!ucbor_dec_ok(d))", "\t\treturn;", "", "\titem.end = d->p;", "\td        = &item;", "", "\tswitch (key) {"]
            for f, (v, has) in zip(fields, at):
                lines += [f"\tcase {f.key}:", f"\t\ts->type = {f.key};", *self.d_tab(self.d_dec_field(f, v, has), 2),
                          "\t\tif (ucbor_dec_ok(d)) {", "\t\t\ttop->mem = d->mem;", "\t\t\treturn;", "\t\t}", "\t\tbreak;"]
            lines += ["\t}", "", "\tmemset(s, 0, sizeof(*s));", "\ts->type = UCDDL_UNKNOWN;"]
        elif form in ("MAP", "KEYS"):
            lines += self.d_dec_map(rule, fields)
        elif form == "OPEN":
            known, more = [f for f in fields if not f.more], [f for f in fields if f.more]
            again = self.d_dec_others(rule, known, more)
            lines += [f"\tconst struct ucbor_dec before = *d;", "", *self.d_dec_map(rule, known), "\tif (!ucbor_dec_ok(d))", "\t\treturn;", "",
                      "\t{", *self.d_tab([again[0].replace("= *d,", "= before,")] + again[1:], 2), "\t}"]
        elif form == "GROUP":
            lines += self.d_tab(self.d_dec_group(fields))
        elif form == "SEQ":
            lines += self.d_tab(self.d_dec_wrap(("SEQ", 0), self.d_dec_group(fields)))
        elif form == "TAIL":
            lines += ["\tsize_t n = ucbor_dec_array(d);", ""]
            for f, (v, has) in zip(fields[:-1], at):
                lines += [f"\tif (n <= {self.d_more(f)}) {{", "\t\tucbor_dec_fail(d);", "\t\treturn;", "\t}", f"\tn -= {1 + self.d_more(f)};",
                          *self.d_tab(self.d_dec_field(f, v, has))]
            lines += self.d_tab(self.d_dec_value(fields[-1], *at[-1], 0, bare=True))
        else:
            pos = self.d_pos(fields)
            rows = [self.d_rows(f, has, "s->") for f, (_, has) in zip(fields, at)]
            last = max((i + 1 for i, r in enumerate(rows) if "OPT" not in r[0][2]), default=0)
            # The tables stop at the first error, and give their default to the fields after it: in a try, that stays
            absent = self.d_absent(fields, rows, lambda i: f"read <= {i}" if self.d_exact else f"n <= {pos[i]}")
            read = self.d_exact and absent
            lines += ["\tsize_t n = ucbor_dec_array(d);", *(["\tuint8_t read = 0;"] if read else []), ""]
            for i, (r, (v, own)) in enumerate(zip(rows, at)):
                # An item that needs the next ones too
                short = [f"\t\tif (n < {pos[i + 1]}) {{", "\t\t\tucbor_dec_fail(d);", "\t\t\treturn;", "\t\t}"] if self.d_more(fields[i]) else []
                ok = " && ucbor_dec_ok(d)" if self.d_exact and i else ""
                lines += [f"\tif (n > {pos[i]}{ok}) {{", *short, *([f"\t\tread = {i + 1};"] if read else []),
                          *self.d_tab(self.d_dec_row(r, 0, v, own, 0), 2), "\t}"]
            lines += ["", "\t// Additional items are skipped", f"\tfor (size_t i = {pos[-1]}; i < n && ucbor_dec_ok(d); i++)", "\t\tucbor_dec_skip(d);",
                      *([] if self.d_loose else ["", "\tucbor_dec_close(d);"])]
            if last:
                lines += [f"\tif (n < {pos[last]})", "\t\tucbor_dec_fail(d);"]
            lines += self.d_tab(absent)
        return [*lines, "}", ""]

    def d_peek(self, fields):
        """Alternatives of a choice that each start with another tag, or are arrays whose first item is another fixed value of one
        byte: (lines that read it in peek, C of its value, value of each alternative), None if they cannot be told apart this way, or if
        there are too few of them for the switch to be smaller than the tries."""
        if len(fields) < self.D_PEEK:
            return None
        tags, firsts = [], []
        for f in fields:
            k = f.kind
            wraps = f.wraps
            tags.append(wraps[0][1] if wraps and wraps[0][0] == "TAG" else None)
            first = None
            if f.handler == "MSG" and not wraps and k.kind != "SELECT":
                form, items = self.parsed[k.rule]
                if form in ("ARRAY", "TAIL") and items:
                    x = items[0]
                    if x.kind.kind == "FIXED" and len(x.kind.data) == 1 and not (x.optional or x.group or x.guard or x.wraps):
                        first = x.kind.data[0]
            firsts.append(first)
        if None not in tags and len(set(tags)) == len(tags):
            return [], "ucbor_dec_tag(&peek)", [self.d_int(t) for t in tags]
        if None not in firsts and len(set(firsts)) == len(firsts):
            return ["ucbor_dec_array(&peek);", ""], "ucbor_dec_ok(&peek) && peek.p < peek.end ? *peek.p : -1", [f"{b:#04x}" for b in firsts]
        return None

    def d_strict_rules(self, rules):
        """Rules whose checks all stay with --lean and --no-dec-limits: a failure there is tried again, it does not only refuse the
        message. Those of a try, of a choice of the first that fits or of a group choice, and those they use."""
        strict = set(self.d_tried)
        for rule in rules:
            form, fields = self.parsed[rule]
            if form in ("FIRST", "SELECT"):
                strict |= {rule, *self.uses(fields)}
        return self.reach(strict) & set(rules)

    def d_soft_rules(self, rules):
        """Rules of the soft fields and those they use: their limits stay with --no-dec-limits, they decide if the field is refused.
        --lean applies: a duplicate key there, for example, is accepted."""
        return self.reach({*self.uses([f for rule in rules for f in self.parsed[rule][1] if f.soft])}) & set(rules)

    @property
    def d_loose(self):
        """--lean here: checks that only refuse the whole message go."""
        return self.d_lean and self.d_relaxed and not self.d_exact

    @property
    def d_ranges(self):
        """The decoder checks the limits of the values here."""
        return self.d_dec_limits or not self.d_relaxed or self.d_in_soft or self.d_exact

    def d_code(self, roots, ways):
        """Lines of the .c after the includes."""
        for rule in self.done:
            self.d_check(rule)
        # Structures that a decoder can try: their code is exact
        self.d_tried, before, self.d_strict, self.d_soft = set(), None, set(self.done), set()
        self.d_once, self.d_shared, self.d_wide, self.d_i64, self.d_fixed_fn = False, {}, False, False, False
        while before != self.d_tried:
            before, self.d_need, self.d_n, self.d_checked, self.d_fixed = set(self.d_tried), set(), 0, 0, set()
            for rule in self.done:
                if rule in ways["dec"]:
                    self.d_dec(rule)
        self.d_once = self.d_checked >= self.D_ONCE
        self.d_fixed_fn = any(len(x) > 1 for x in self.d_fixed) or len(self.d_fixed) >= self.D_FIXED
        # int with ucbor_dec_i64() too if the file has int64
        self.d_wide = self.d_i64
        self.d_strict, self.d_soft = self.d_strict_rules(ways["dec"]), self.d_soft_rules(ways["dec"])
        self.d_share(ways)
        c, self.d_need, self.d_n = [], set(), 0
        behind = [r for r in self.done if any(r == used and pointer for rule in self.done for used, pointer in self.links(self.parsed[rule][1]))]
        for rule in behind:
            s = self.struct(rule)
            c += [f"static bool enc_{s}(struct ucbor_enc *e, const struct {s} *s);"] * (rule in ways["enc"])
            c += [f"static void dec_{s}(struct ucbor_dec *d, struct {s} *s);"] * (rule in ways["dec"])
        c += [""] * bool(c)
        for rule in self.done:
            group = self.d_shared.get(rule)
            if group and rule == group["alts"][0]:
                c += [LINE, *self.d_shared_code(group, ways)]
            for way in ("enc", "dec"):
                if rule in ways[way]:
                    c += [LINE, f"// {rule}", ""] if c[-3:-2] != [f"// {rule}"] and (way == "enc" or rule not in ways["enc"]) else []
                    c += self.d_enc(rule) if way == "enc" else self.d_dec(rule)
        # Before the helpers: the encoding of .cbor in the printers needs some
        self.p_out = self.p_code(roots, ways)
        helpers = []
        for h in self.D_HELPERS:
            if h in self.d_need:
                helpers += [*getattr(self, h).splitlines(), ""]
        c = [line.rstrip() for line in ([LINE, "", *helpers] if helpers else []) + c + [LINE, ""]]
        for rule in roots:
            s = self.struct(rule)
            if rule in ways["enc"] and self.d_lean:
                # What was added before an error stays
                c += [f"bool {s}_enc(struct ucbor_enc *e, const struct {s} *s)", "{", f"\treturn enc_{s}(e, s) && ucbor_enc_ok(e);", "}", ""]
            elif rule in ways["enc"]:
                c += [f"bool {s}_enc(struct ucbor_enc *e, const struct {s} *s)", "{", "\tsize_t at = e->len;", "",
                      f"\tif (enc_{s}(e, s) && ucbor_enc_ok(e))", "\t\treturn true;", "", "\tucbor_enc_rewind(e, at);", "\treturn false;", "}", ""]
            if rule in ways["dec"]:
                c += [f"bool {s}_dec(struct ucbor_dec *d, struct {s} *s)", "{", "\tmemset(s, 0, sizeof(*s));", f"\tdec_{s}(d, s);", "",
                      "\treturn ucbor_dec_ok(d);", "}", ""]
        return c

    # ---- Printers ----
    # Their text is that of ucddl_print_*() on the message that the encoder writes, with the names of --names: they follow
    # put_item() of ucddl-text.c on the rows of these names, as the generator knows them.

    P_FORMS = {"json": "UCDDL_TEXT_JSON", "line": "UCDDL_TEXT_LINE", "yaml": "UCDDL_TEXT_YAML", "edn": "UCDDL_TEXT_EDN"}
    P_LINES = ("yaml", "edn")       # on several lines: the printers take the depth
    P_SEP = {"json": ",", "line": ", "}
    P_COLON = {"json": ":", "line": ": "}
    P_SECRET = '\\"***\\"'

    def p_prints(self, rule):
        """Forms of print= of a root."""
        words = self.option(rule).get("print")
        return words.split(",") if words else []

    def p_tables(self):
        """The names of --names as rows: self.p_names {var: (form, [Row])}, self.p_values {var: [text of a C string or None]}."""
        self.json_names()
        self.p_names, self.p_values = {}, {}
        row = re.compile(r'\t\{ (NULL|"((?:\\.|[^"\\])*)"), \{ (NULL|\.sub = &(\w+)|\.values = (\w+)|\.put = \w+) \}, (\w+), UCDDL_N_(\w+), (\d+) \},')
        for var, lines in self.names_done.items():
            if lines[0].startswith("static const char *const"):
                self.p_values[var] = [None if x.strip() == "NULL," else x.strip()[1:-2] for x in lines[1:-2]]
                continue
            m = re.search(r"const struct ucddl_names (\w+) = \{ \w+, \d+, UCDDL_NAMES_(\w+) \}", "\n".join(lines))
            rows = [Row(r[2], r[4], r[5], int(r[6]) if r[6].isdigit() else r[6], r[7], int(r[8])) for x in lines if (r := row.match(x))]
            self.p_names[m[1]] = (m[2], rows)

    @staticmethod
    def p_bytes(text):
        """Bytes of the text of a C string."""
        out, i = bytearray(), 0
        while i < len(text):
            if re.fullmatch(r"\\[0-7]{3}", text[i:i + 4]):
                out.append(int(text[i + 1:i + 4], 8))
                i += 4
            else:
                i += text[i] == "\\"
                out += text[i].encode()
                i += 1
        return bytes(out)

    @staticmethod
    def p_head(data):
        """Major type, value or length, and what follows the head of an encoded item."""
        major, info = data[0] >> 5, data[0] & 31
        if info < 24 or major == 7:
            return major, info, data[1:]
        size = 1 << info - 24
        return major, int.from_bytes(data[1:1 + size], "big"), data[1 + size:]

    @staticmethod
    def p_json_text(data):
        """A text as put_text() writes it, in a C string."""
        out = b"".join(b"\\u00%02x" % c if c < 0x20 else b"\\" + bytes([c]) if c in b'"\\' else bytes([c]) for c in data)
        return "".join(chr(c) if 0x20 <= c < 0x7f and c not in b'"\\' else "\\" + chr(c) if c in b'"\\' else f"\\{c:03o}" for c in b'"' + out + b'"')

    @staticmethod
    def p_word(data):
        """As is_word() of ucddl-text.c."""
        return bool(data) and data[:1] != b"-" and not data[:1].isdigit() and all(chr(c).isascii() and (chr(c).isalnum() or c in b"_-") for c in data)

    def p_find(self, names, key):
        """Row of a key or of a CBOR type, as find()."""
        if names is None:
            return None
        form, rows = self.p_names[names]
        return next((r for r in rows[:len(rows) - (form == "KEYS")] if r.key == key), None)

    def p_find_key(self, names, data):
        """Row of an encoded key of a map, and the names of the next ones, as put_key()."""
        if names is None:
            return None
        form, rows = self.p_names[names]
        if form == "KEYS":
            keys, at = self.p_bytes(rows[-1].name), 0
            for r in rows[:-1]:
                if keys[at:at + r.key] == data:
                    return r
                at += r.key
            return None
        major, n, _ = self.p_head(data)
        return self.p_find(names, n) if form == "MAP" and major == 0 else None

    def p_list_row(self, names):
        """Row of each item of a list, or of each value of a map."""
        return self.p_names[names][1][0] if names is not None and self.p_names[names][0] == "LIST" else None

    @staticmethod
    def p_value_of(row):
        """name and names for the value of a row, as put_value()."""
        return row, row.sub if row is not None and row.kind == "VALUE" else None

    def p_start(self, name, names):
        """Start of put_item()."""
        if names is not None and self.p_names[names][0] == "ITEM":
            return self.p_names[names][1][0], None
        return name, names

    def p_choose(self, name, names, cbor):
        """A turn of the loop of put_item(): the row of a choice for the CBOR type."""
        if names is not None and self.p_names[names][0] == "CHOICE":
            found = self.p_find(names, cbor)
            if found is not None or cbor != "UCBOR_TAG":
                return self.p_value_of(found)
        return name, names

    def p_var(self, name):
        self.p_n += 1
        return f"{name}{self.p_n}"

    def p_func(self, form, rule, name, names):
        """C name of the printer of a rule with this name and these names."""
        key = (form, rule, name, names)
        if key not in self.p_funcs:
            s = self.struct(rule)
            same = sum(k[:2] == (form, rule) for k in self.p_funcs)
            self.p_funcs[key] = f"{form}_{s}{f'__{same + 1}' if same else ''}"
            self.p_todo.append(key)
        return self.p_funcs[key]

    def p_code(self, roots, ways):
        """Printers of the roots that have print=."""
        wanted = [(rule, form) for rule in roots for form in self.p_prints(rule)]
        if not wanted:
            return [], {}
        self.p_tables()
        self.p_funcs, self.p_todo, self.p_arrays, self.p_n, self.p_ways = {}, [], {}, 0, ways
        self.p_calls, self.p_bufs, self.p_encs = {}, set(), []
        starts = [(rule, form, self.p_func(form, rule, *self.p_start(None, n if (n := self.names_type.get(rule)) in self.p_names else None)))
                  for rule, form in wanted]
        bodies = []
        while self.p_todo:
            bodies += self.p_rule(*self.p_todo.pop(0))
        public, h = [], {}
        for rule, form, f in starts:
            s, seen, todo = self.struct(rule), set(), [f]
            while todo:
                seen.add(g := todo.pop())
                todo += self.p_calls.get(g, set()) - seen
            # A .cbor field is encoded in the buffer of the caller, to print its bytes
            buf = ", uint8_t *buf, size_t size" if seen & self.p_bufs else ""
            head = f"void {s}_{form}(const struct {s} *s{buf}, void (*out)(void *ctx, char c), void *ctx)"
            h.setdefault(rule, []).append(head + ";")
            public += [head, "{", f"\tstruct ucddl_out o = {{ .out = out, .ctx = ctx, .flat = {'false' if form in self.P_LINES else 'true'}, .fresh = true"
                       + (", .buf = buf, .size = size" if buf else "") + " };", "", f"\t{f}(s, &o{', 0' if form in self.P_LINES else ''});", "}", ""]
        decls = [f"static void {f}(const struct {self.struct(k[1])} *s, struct ucddl_out *o{', uint8_t depth' if k[0] in self.P_LINES else ''});"
                 for k, f in self.p_funcs.items()]
        arrays = [line for var, texts in self.p_arrays.items()
                  for line in (f"static const char *const {var}[] = {{", *(f'\t"{t}",' if t else "\tNULL," for t in texts), "};", "")]
        return [LINE, "// Printers", "", *arrays, *self.p_encs, *decls, "", *bodies, *public], h

    def p_rule(self, form, rule, name, names):
        """Printer of a rule: put_item() of its value, without the start."""
        kind, fields = self.parsed[rule]
        s, t, func = self.struct(rule), Text(), self.p_funcs[(form, rule, name, names)]
        self.p_now, self.p_d = (rule, func), 0
        if kind in ("MAP", "KEYS", "OPEN", "ARRAY"):
            name, names = self.p_choose(name, names, "UCBOR_MAP" if kind != "ARRAY" else "UCBOR_ARRAY")
            if name is not None and name.kind == "SECRET":
                self.p_secret(t, form)
            elif kind == "ARRAY":
                self.p_array(t, form, fields, names)
            else:
                self.p_map(t, form, rule, fields, names)
        elif kind == "TAIL":
            name, names = self.p_choose(name, names, "UCBOR_ARRAY")
            if name is not None and name.kind == "SECRET":
                self.p_secret(t, form)
            else:
                self.p_array(t, form, fields[:-1], names, fields[-1])
        elif kind in ("INNER", "NE", "TAG", "CBOR"):
            v, own = self.d_at("s->", fields[0])
            rows = self.d_rows(fields[0], own, "s->")
            if kind in ("TAG", "CBOR"):
                rows = [(None, self.d_wraps(rule), set(), None, None), *rows]
            self.p_row(t, form, rows, 0, v, own, name, names)
        elif kind in ("CHOICE", "FIRST"):
            t.code("switch (s->type) {")
            for f in fields:
                v, own = self.d_at("s->", f)
                alt = Text()
                self.p_row(alt, form, self.d_rows(f, own, "s->"), 0, v, own, name, names)
                lines = alt.render()
                t.code(f"case {f.key}:", *Text.tab(self.p_case(lines)), "\tbreak;")
            null = Text()
            self.p_null(null, form, name, names)
            t.code("default:", *Text.tab(null.render()), "\tbreak;", "}")
        else:
            stop(rule, f"print: form {kind} not supported yet")
        body = t.render()
        uses = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', " ".join(body))
        unused = [f"(void){x};" for x in ("s", "depth") if not re.search(rf"\b{x}\b", uses) and (x == "s" or form in self.P_LINES)]
        return [f"static void {func}(const struct {s} *s, struct ucddl_out *o{', uint8_t depth' if form in self.P_LINES else ''})", "{",
                *Text.tab(unused + [""] * bool(unused) + body), "}", ""]

    def p_D(self, more=0):
        """C of the depth of put_item() here."""
        d = self.p_d + more
        return "depth" if d == 0 else f"depth + {d}"

    def p_tok(self, t, form):
        """YAML: before a key, a value or a tag."""
        if form == "yaml":
            t.code("ucddl_token(o);")

    def p_secret(self, t, form):
        self.p_tok(t, form)
        t.put(self.P_SECRET)

    def p_colon(self, t, form):
        if form == "edn":
            t.put(": ")
        elif form == "yaml":
            t.code("ucddl_yaml_colon(o);")
        else:
            t.put(self.P_COLON[form])

    def p_sep(self, t, form, more, item):
        """Before an item. more: C, true if an item is before it."""
        if form == "yaml":
            t.code(f"ucddl_yaml_next(o, {more}, {self.p_D()}, {'true' if item else 'false'});")
        elif form == "edn":
            t.code(f"ucddl_edn_next(o, {more}, {self.p_D()});")
        elif more == "true":
            t.put(self.P_SEP[form])
        elif more != "false":
            sep = Text()
            sep.put(self.P_SEP[form])
            t.block(f"if ({more})", sep)

    @staticmethod
    def p_and(a, b):
        if a is None or a == "1":
            return b
        if b == "1":
            return a
        return "0" if "0" in (a, b) else f"{a} && {b}" if " || " not in a + b else f"({a}) && ({b})"

    @staticmethod
    def p_or(terms):
        terms = [x for x in dict.fromkeys(terms) if x != "0"]
        return "1" if "1" in terms else " || ".join(f"({x})" if " " in x else x for x in terms) or "0"

    def p_nest_rows(self, rows, i, v, own, seen=()):
        """C: the item of these rows is an array or a map, after its tags: is_short() of YAML. "1", "0" or a test."""
        x, wrap, flags, _, _ = rows[i]
        if wrap is None:
            inner = self.p_nest_value(x, v, seen)
        elif wrap[0] == "CBOR":
            inner = "0"
        else:
            inner = self.p_nest_rows(rows, i + 1, v, own, seen)
        test = None if x is None or "DEF" in flags else self.d_has_value(rows[i], v)
        return self.p_and(test, inner) if test is not None and "NULL" in flags and "OPT" not in flags else inner

    def p_nest_value(self, x, v, seen):
        h = x.handler
        if h in ("LIST", "BITS"):
            return "1"
        if h == "RAW":
            return f"ucddl_is_nested({v}.p, {v}.len)"
        if h not in ("MSG", "PTR"):
            return "0"
        rule = x.kind.rule
        if rule in seen:
            stop(rule, "print: yaml of a rule inside itself without a map or an array, not supported yet")
        kind, fields = self.parsed[rule]
        base = f"{v}->" if h == "PTR" else f"{v}."
        if kind in ("MAP", "KEYS", "OPEN", "ARRAY", "TAIL", "SELECT", "SEQ", "GROUP"):
            return "1"
        if kind == "CBOR":
            return "0"
        if kind in ("INNER", "NE", "TAG"):
            fv, fown = self.d_at(base, fields[0])
            return self.p_nest_rows(self.d_rows(fields[0], fown, base), 0, fv, fown, (*seen, rule))
        terms = []
        for f in fields:
            fv, fown = self.d_at(base, f)
            terms.append(self.p_and(f"{base}type == {f.key}", self.p_nest_rows(self.d_rows(f, fown, base), 0, fv, fown, (*seen, rule))))
        return self.p_or(terms)

    def p_count(self, entries):
        """C of the number of items, and the most there can be (None: no limit known)."""
        known, terms, most = 0, [], 0
        for e in entries:
            if e["loop"] is not None:
                terms.append(e["n"])
                most = None
            elif e["w"] is None:
                known += 1
            else:
                terms.append(f"({e['w']})")
                most = most if most is None else most + 1
        return " + ".join(terms + [str(known)] * bool(known or not terms)), None if most is None else most + known

    def p_nests(self, t, form, entries):
        """C: one of the items is an array or a map. YAML and EDN only."""
        if form not in self.P_LINES:
            return "0"
        terms = []
        for e in entries:
            if e["loop"] is not None and e["i"] is not None and re.search(rf"\b{e['i']}\b", e["nest"]):
                # Known for each item: looked for first
                var = self.p_var("nest")
                t.code(f"bool {var} = false;", "", f"{e['loop']} {{", f"\tif ({e['nest']}) {{", f"\t\t{var} = true;", "\t\tbreak;", "\t}", "}", "")
                terms.append(var)
            elif e["loop"] is not None:
                terms.append(self.p_and(f"{e['n']} > 0", e["nest"]))
            else:
                terms.append(self.p_and(e["w"], e["nest"]))
        return self.p_or(terms)

    def p_box(self, t, form, c, count, nest, most, fill):
        count, top = count if isinstance(count, tuple) else (count, None)
        """A map or an array: { or [, the items by fill(), and the end. YAML: on one line as is_short()."""
        end = chr(ord(c) + 2)
        if form not in self.P_LINES:
            t.put(c)
            fill()
            t.put(end)
            return
        # None: as its parent. Else what makes it short, empty: always
        short = None
        if nest != "1" and not (most is not None and count.isdigit() and int(count) > most):
            short = [f"{self.p_D()} > 0"] * (self.p_d == 0)
            short += [f"{count} <= {most}"] * (most is not None and not count.isdigit() and (top is None or top > most))
            short += [f"!({nest})" if " " in nest else f"!{nest}"] * (nest != "0")
        flat = self.p_var("flat") if short is not None else None
        if flat:
            t.code(f"bool {flat} = o->flat;", "", f"o->flat = {flat} || ({' && '.join(short)});" if len(short) > 1 else
                   f"o->flat = {flat} || {short[0]};" if short else "o->flat = true;")
        if form == "edn":
            t.put(c)
            fill()
            t.code(f"ucddl_edn_close(o, '{end}', {count}, {self.p_D()});")
        else:
            t.code(f"ucddl_yaml_open(o, '{c}', {count});")
            fill()
            t.code(f"ucddl_yaml_close(o, '{end}');")
        if flat:
            t.code(f"o->flat = {flat};")

    def p_entry(self, w, body, nest, loop=None, i=None, n=None, pre=(), key=None):
        return {"w": w, "body": body, "nest": nest, "loop": loop, "i": i, "n": n, "pre": list(pre), "key": key}

    def p_null(self, t, form, name, names):
        """null, or what is secret."""
        name, names = self.p_choose(name, names, "UCBOR_NULL")
        self.p_tok(t, form)
        t.put(self.P_SECRET if name is not None and name.kind == "SECRET" else "null")

    def p_items(self, t, form, entries, item=False):
        """Items of a map or an array, with their separators. A loop: an item for each turn, i: its index if each turn has an item."""
        reads, state = [], "none"
        for e in entries:
            reads.append(state == "var" or e["loop"] is not None and state == "none" and e["i"] is None)
            state = "some" if e["loop"] is None and e["w"] is None or state == "some" else "var"
        more = self.p_var("more") if any(reads) else None
        if more:
            t.code(f"bool {more} = false;", "")
        state = "none"
        for k, e in enumerate(entries):
            loop, w = e["loop"], e["w"]
            one = Text()
            one.code(*e["pre"])
            if state == "some":
                flag = "true"
            elif state == "var" or reads[k]:
                flag = more
            elif loop is not None:
                flag = f"{e['i']} > 0"
            else:
                flag = "false"
            if e["key"] is not None:
                one.code(f'ucddl_yaml_key(o, {flag}, {self.p_D()}, "{e["key"]}");')
            else:
                self.p_sep(one, form, flag, item)
            one.add(e["body"])
            later = any(reads[k + 1:])
            if state != "some" and (flag == more or later and (w is not None or loop is not None)):
                one.code(f"{more} = true;")
            if loop is not None:
                looped = Text()
                looped.block(loop, one)
                one = looped
            if w is None:
                t.add(one)
            else:
                t.block(f"if ({w})", one)
            state = "some" if loop is None and w is None or state == "some" else "var"

    def p_key(self, form, row, data):
        """Text of the key of a field of a map, as put_key(): of a C string."""
        major, n, rest = self.p_head(data)
        if form == "edn":
            # The key as it is, its name in a comment if it differs
            note = f"/ {row.name} / " if row is not None and not (major == 3 and self.p_bytes(row.name) == rest[:n]) else ""
            if major in (0, 1):
                return note + str(n if major == 0 else -1 - n)
            if major == 3:
                return note + self.p_json_text(rest[:n])
            if major == 2:
                return note + f"h'{rest[:n].hex()}'"
            stop("print", f"key {data.hex()} not supported yet")
        if form == "json":
            if row is not None:
                return f'\\"{row.name}\\"'
            if major in (0, 1):
                return f'\\"{n if major == 0 else -1 - n}\\"'
            return self.p_json_text(rest[:n]) if major == 3 else f'\\"{data.hex()}\\"'
        if row is not None:
            return row.name
        if major == 3 and self.p_word(rest[:n]):
            return c_text(rest[:n])
        if major in (0, 1):
            return str(n if major == 0 else -1 - n)
        if major == 3:
            return self.p_json_text(rest[:n])
        if major == 2:
            return f"h'{rest[:n].hex()}'"
        stop("print", f"key {data.hex()} not supported yet")

    def p_keyed(self, t, form, key):
        """Key and colon before the value, but YAML: in ucddl_yaml_key() of the entry. Returns the key of the entry."""
        if form == "yaml":
            return key
        t.put(key)
        self.p_colon(t, form)
        return None

    def p_map(self, t, form, rule, fields, names):
        entries = []
        for f in fields:
            v, own = self.d_at("s->", f)
            body = Text()
            if f.more:
                # Other entries: keys without names, as the decoder only puts there what the fields do not have
                i = self.p_var("i")
                (key, kv, _), (value, vv, vhas) = self.d_items(f, v, i)
                vrows = self.d_rows(value, vhas, "s->")
                self.p_d += 1
                self.p_key_value(body, form, key, kv)
                self.p_colon(body, form)
                self.p_row(body, form, vrows, 0, vv, vhas, *self.p_start(*self.p_value_of(self.p_list_row(names))))
                self.p_d -= 1
                entries.append(self.p_entry(None, body, self.p_nest_rows(vrows, 0, vv, vhas), f"for (uint8_t {i} = 0; {i} < {own}{self.p_limit(f.kind, i)}; {i}++)",
                                            i, f"{own}"))
                continue
            rows = self.d_rows(f, own, "s->")
            w = self.d_written(rows[0], v)
            data = f.data or (head(0, int(f.key)) if int(f.key) >= 0 else head(1, -1 - int(f.key)))
            row = self.p_find_key(names, data)
            self.p_d += 1
            key = self.p_keyed(body, form, self.p_key(form, row, data))
            self.p_row(body, form, rows, 0, v, own, *self.p_start(*self.p_value_of(self.p_list_row(names) or row)), checked=w is not None)
            self.p_d -= 1
            entries.append(self.p_entry(w, body, self.p_nest_rows(rows, 0, v, own), key=key))
        self.p_box(t, form, "{", self.p_count(entries), self.p_nests(t, form, entries), 4, lambda: self.p_items(t, form, entries))

    @staticmethod
    def p_limit(k, i):
        return f" && {i} < {k.high}" if k.high is not None and k.high < 255 else ""

    def p_array(self, t, form, fields, names, tail=None):
        """Array with a place for each item, an object if it has names. tail: list of the items after the fields."""
        table = self.p_names[names] if names is not None else None
        named = table is not None and table[0] == "ARRAY"
        tuple_ = table is not None and table[0] == "TUPLE"
        listed = table[1][-1] if tuple_ else self.p_list_row(names)

        keys = {}

        def head_of(body, p):
            """Name of the item at p, and the row of its value."""
            row = table[1][p] if (named or tuple_) and p < len(table[1]) else listed
            if named and form == "edn":
                body.put(f"/ {row.name} / " if row is not None else "")
            elif named:
                keys[p] = self.p_keyed(body, form, f'\\"{row.name if row is not None else p}\\"' if form == "json" else row.name if row is not None else str(p))
            return self.p_start(*self.p_value_of(row))

        pos = self.d_pos(fields)
        at = [self.d_at("s->", f) for f in fields]
        rows = [self.d_rows(f, own, "s->") for f, (_, own) in zip(fields, at)]
        last = max((i + 1 for i, r in enumerate(rows) if "OPT" not in r[0][2]), default=0)
        if tail is not None and last < len(fields):
            stop(tail.where or "print", "print: optional items before a list at the end of an array, not supported")
        count = None
        if last < len(fields):
            count = self.p_var("n")
            t.code(f"uint8_t {count} = {pos[last]};")
            for i in range(last, len(fields)):
                t.code(f"if ({self.d_written(rows[i][0], at[i][0]) or 1})", f"\t{count} = {pos[i + 1]};")
            t.code("")
        entries = []
        self.p_d += 1
        for i, (f, r, (v, own)) in enumerate(zip(fields, rows, at)):
            p = pos[i]
            if f.kind.kind == "SELECT":
                if len(r) > 1 or "OPT" in r[0][2]:
                    stop(f.where or "print", "print: an optional group choice in an array, not supported yet")
                # Two items: the number of the alternative, then its value
                base = f"{v}->" if f.kind.pointer else f"{v}."
                body = Text()
                name, names2 = self.p_choose(*head_of(body, p), "UCBOR_UINT")
                if name is not None and name.kind == "SECRET":
                    self.p_secret(body, form)
                else:
                    self.p_num(body, form, f"{base}type", False, False, name)
                entries.append(self.p_entry(None if i < last else f"{count} > {p}", body, "0", key=keys.get(p)))
                body = Text()
                name, names2 = head_of(body, p + 1)
                cases, nests = Text(), []
                cases.code(f"switch ({base}type) {{")
                for alt in self.parsed[f.kind.rule][1]:
                    av, aown = self.d_at(base, alt)
                    arows = self.d_rows(alt, aown, base)
                    one = Text()
                    self.p_row(one, form, arows, 0, av, aown, name, names2)
                    cases.code(f"case {alt.key}:", *Text.tab(self.p_case(one.render())), "\tbreak;")
                    nests.append(self.p_and(f"{base}type == {alt.key}", self.p_nest_rows(arows, 0, av, aown)))
                null = Text()
                self.p_null(null, form, name, names2)
                cases.code("default:", *Text.tab(null.render()), "\tbreak;", "}")
                body.add(cases)
                entries.append(self.p_entry(None if i < last else f"{count} > {p + 1}", body, self.p_or(nests), key=keys.get(p + 1)))
                continue
            if self.d_more(f):
                stop(f.where or "print", "print: a field of more than one item in an array, not supported yet")
            body = Text()
            self.p_row(body, form, r, 0, v, own, *head_of(body, p), checked=i >= last)
            entries.append(self.p_entry(None if i < last else f"{count} > {p}", body, self.p_nest_rows(r, 0, v, own), key=keys.get(p)))
        if tail is not None:
            v, own = self.d_at("s->", tail)
            if named and len(table[1]) > pos[-1]:
                stop(tail.where or "print", "print: names of the items of a list at the end of an array, not supported yet")
            i = self.p_var("i")
            body, nests = Text(), []
            if named and form != "edn":
                self.p_tok(body, form)
                body.put('\\"' if form == "json" else "")
                body.code(f"ucddl_put_u32(o, {pos[-1]}U + {i}, 0);")
                body.put('\\"' if form == "json" else "")
                self.p_colon(body, form)
            for item, iv, ihas in self.d_items(tail, v, i):
                irows = self.d_rows(item, ihas, "s->")
                self.p_row(body, form, irows, 0, iv, ihas, *self.p_start(*self.p_value_of(listed)))
                nests.append(self.p_nest_rows(irows, 0, iv, ihas))
            entries.append(self.p_entry(None, body, self.p_or(nests), f"for (uint8_t {i} = 0; {i} < {own}{self.p_limit(tail.kind, i)}; {i}++)", i, own))
        self.p_d -= 1
        named = named and form != "edn"
        self.p_box(t, form, "{" if named else "[", self.p_count(entries), self.p_nests(t, form, entries), 4 if named else None,
                   lambda: self.p_items(t, form, entries, item=not named))

    def p_row(self, t, form, rows, i, v, own, name, names, checked=False):
        """A row of the field, as enc_field(), and the turns of put_item() for its tags."""
        x, wrap, flags, _, _ = rows[i]
        test = None if x is None or "DEF" in flags or checked else self.d_has_value(rows[i], v)
        body = Text()
        if wrap is None:
            self.p_value(body, form, x, v, own, name, names)
        elif wrap[0] in ("GUARD", "INNER", "NE"):
            self.p_row(body, form, rows, i + 1, v, own, name, names)
        elif wrap[0] == "CBOR":
            name, names = self.p_choose(name, names, "UCBOR_BSTR")
            if name is not None and name.kind == "SECRET":
                self.p_secret(body, form)
            else:
                self.p_cbor_bytes(body, form, rows, i + 1, v, own)
        elif wrap[0] == "TAG":
            name, names = self.p_choose(name, names, "UCBOR_TAG")
            if name is not None and name.kind == "SECRET":
                self.p_secret(body, form)
            else:
                if form in ("line", "edn"):
                    body.put(f"{wrap[1]}(")
                elif form == "yaml":
                    body.code(f'ucddl_yaml_tag(o, "{wrap[1]}");')
                self.p_row(body, form, rows, i + 1, v, own, name, names)
                if form in ("line", "edn"):
                    body.put(")")
                elif form == "yaml":
                    body.code("ucddl_yaml_untag(o);")
        else:
            stop("print", f"{wrap[0]} not supported yet")
        if test is None:
            t.add(body)
        elif "NULL" in flags and "OPT" not in flags:
            null = Text()
            self.p_null(null, form, name, names)
            t.either(test, body, null, self.d_not(test))
        else:
            t.block(f"if ({test})", body)

    def p_cbor_bytes(self, t, form, rows, i, v, own):
        """A byte string of encoded CBOR: encoded in the buffer of the caller by a function, then printed as bytes. null if it does not fit."""
        rule, func = self.p_now
        if rule not in self.p_ways["enc"]:
            stop(rule, "print: .cbor needs the encoder, root=dec")
        self.p_bufs.add(func)
        loops = list(dict.fromkeys(re.findall(r"\bi\d+\b", f"{v} {own}")))
        s, enc = self.struct(rule), f"cbor_{self.struct(rule)}__{self.p_var('')}"
        lines = self.d_enc_row(rows, i, v, own, 50)
        unused = [] if any("s->" in x or "(s)" in x for x in lines) else ["\t(void)s;", ""]
        self.p_encs += [f"static bool {enc}(struct ucbor_enc *e, const struct {s} *s{''.join(f', uint8_t {x}' for x in loops)})", "{", *unused,
                        *self.d_tab(lines), "", "\treturn true;", "}", ""]
        bytes_, null = Text(), Text()
        self.p_tok(bytes_, form)
        self.p_tok(null, form)
        bytes_.put('\\"' if form == "json" else "h'")
        bytes_.code("ucddl_put_hex(o, o->buf, e.len);")
        bytes_.put('\\"' if form == "json" else "'")
        null.put("null")
        inner = Text()
        inner.code("struct ucbor_enc e;", "", "ucbor_enc_init(&e, o->buf, o->size);")
        inner.either(f"{enc}(&e, s{''.join(f', {x}' for x in loops)}) && ucbor_enc_ok(&e)", bytes_, null, None)
        t.code("{", *Text.tab(inner.render()), "}")

    def p_cbor(self, x):
        """CBOR type of the value of the field, None if it is only known when printing."""
        k, h = x.kind, x.handler
        if h in ("UINT", "MASK") or h == "INT64" and k.kind == "UINT":
            return "UCBOR_UINT"
        if h in ("INT", "INT64", "ENUM"):
            return "UCBOR_UINT" if k.low is not None and k.low >= 0 else None
        if h == "FIXED":
            major = k.data[0] >> 5
            return MAJOR[major] if major < 4 else {0xf4: "UCBOR_BOOL", 0xf5: "UCBOR_BOOL", 0xf6: "UCBOR_NULL"}.get(k.data[0], "UCBOR_FLOAT" if k.data[0] > 0xf8 else "UCBOR_SIMPLE")
        return {"BOOL": "UCBOR_BOOL", "BSTR": "UCBOR_BSTR", "BYTES": "UCBOR_BSTR", "TSTR": "UCBOR_TSTR", "CSTR": "UCBOR_TSTR", "FLOAT": "UCBOR_FLOAT",
                "HALF": "UCBOR_FLOAT", "NUMF": "UCBOR_FLOAT", "TYPED": "UCBOR_TAG", "BITS": "UCBOR_ARRAY",
                "LIST": "UCBOR_MAP" if k.kind == "PAIRS" else "UCBOR_ARRAY"}.get(h)

    def p_value(self, t, form, x, v, own, name, names):
        """The value of a field, after its tags."""
        h = x.handler
        if h in ("MSG", "PTR"):
            # Its printer goes on with put_item()
            callee = self.p_func(form, x.kind.rule, name, names)
            self.p_calls.setdefault(self.p_now[1], set()).add(callee)
            t.code(f"{callee}({'&' if h == 'MSG' else ''}{v}, o{', ' + self.p_D() if form in self.P_LINES else ''});")
            return
        if h == "TYPED":
            self.p_typed(t, form, x, v, own, name, names)
            return
        cbor = self.p_cbor(x)
        if cbor is None and h != "RAW":
            # A signed number: the same rows for both signs, or the printer cannot know
            if self.p_choose(name, names, "UCBOR_UINT") != self.p_choose(name, names, "UCBOR_NINT"):
                stop(x.where or "print", "print: a choice that depends on the sign, not supported yet")
            cbor = "UCBOR_UINT"
        if cbor is not None:
            name, names = self.p_choose(name, names, cbor)
        elif names is not None and self.p_names[names][0] == "CHOICE":
            stop(x.where or "print", "print: raw in a choice, not supported yet")
        if name is not None and name.kind == "SECRET":
            self.p_secret(t, form)
            return
        if h in ("BOOL", "FIXED", "BSTR", "BYTES", "TSTR", "CSTR", "FLOAT", "HALF", "NUMF"):
            self.p_tok(t, form)
        size = x.size if h not in ("HALF",) else 2
        match h:
            case "UINT" | "INT" | "INT64" | "ENUM" | "MASK":
                self.p_num(t, form, v, *self.p_signed(x), name)
            case "BOOL":
                t.code(f'ucddl_put(o, {v} ? "true" : "false");')
            case "FIXED":
                self.p_fixed(t, form, x, name)
            case "BSTR" | "BYTES":
                t.put('\\"' if form == "json" else "h'")
                t.code(f"ucddl_put_hex(o, {v}.p, {v}.len);" if h == "BSTR" else f"ucddl_put_hex(o, {v}, {x.size});")
                t.put('\\"' if form == "json" else "'")
            case "TSTR":
                t.code(f"ucddl_put_text(o, (const char *){v}.p, {v}.len);")
            case "CSTR":
                t.code(f"ucddl_put_text(o, {v}, strlen({v}));")
            case "RAW":
                if names is not None:
                    stop(x.where or "print", "print: raw with names, not supported yet")
                call = {"json": "ucddl_print_json(&d, NULL, o->out, o->ctx)", "line": "ucddl_print_line(&d, NULL, ucddl_text_put_float, o->out, o->ctx)",
                        "yaml": f"ucddl_print_yaml_in(&d, o, {self.p_D()})", "edn": f"ucddl_print_edn_in(&d, o, {self.p_D()})"}[form]
                t.code("{", "\tstruct ucbor_dec d;", "", f"\tucbor_dec_init(&d, {v}.p, {v}.len);", f"\t{call};", "}")
            case "FLOAT" | "HALF" | "NUMF":
                if form == "json" and (name is None or name.kind != "FLOAT"):
                    t.code(f"ucddl_put_float_hex(o, &{v}, {size});")
                else:
                    t.code(f"ucddl_put_float_num(o, &{v}, {size}, {self.P_FORMS[form]});")
            case "LIST":
                self.p_list(t, form, x, v, own, name, names)
            case "BITS":
                self.p_bits(t, form, v, 8 * x.size)
            case _:
                stop(x.where or "print", f"print: {h} not supported yet")

    @staticmethod
    def p_signed(x):
        """Signed and 64 bits, of an integer field."""
        k, h = x.kind, x.handler
        return h == "INT" or h == "INT64" and k.kind != "UINT" or h == "ENUM" and k.low is not None and k.low < 0, x.size == 8

    @staticmethod
    def p_case(lines):
        """Lines of a case: in a block if they declare a variable."""
        return ["{", *Text.tab(lines), "}"] if any(re.match(r"(bool|uint8_t|struct) ", x) for x in lines) else lines

    def p_typed(self, t, form, x, v, own, name, names):
        """A typed array: its tag, then a byte string of its memory, as the encoder writes it."""
        name, names = self.p_choose(name, names, "UCBOR_TAG")
        if name is not None and name.kind == "SECRET":
            self.p_secret(t, form)
            return
        if form in ("line", "edn"):
            t.put(f"{x.kind.tag}(")
        elif form == "yaml":
            t.code(f'ucddl_yaml_tag(o, "{x.kind.tag}");')
        name, names = self.p_choose(name, names, "UCBOR_BSTR")
        if name is not None and name.kind == "SECRET":
            self.p_secret(t, form)
        else:
            shift = self.typed_size(x.kind.tag).bit_length() - 1
            self.p_tok(t, form)
            t.put('\\"' if form == "json" else "h'")
            t.code(f"ucddl_put_hex(o, (const uint8_t *){v}, (size_t){own}{f' << {shift}' if shift else ''});")
            t.put('\\"' if form == "json" else "'")
        if form in ("line", "edn"):
            t.put(")")
        elif form == "yaml":
            t.code("ucddl_yaml_untag(o);")

    def p_num(self, t, form, v, signed, wide, name):
        self.p_tok(t, form)
        div = name.arg if name is not None and name.kind == "DIV" else 0
        put = f"ucddl_put_{'i' if signed else 'u'}{64 if wide else 32}"
        if form == "edn":
            # The number as it is, what it means in a comment
            t.code(f"{put}(o, {v}, 0);")
            if div:
                t.put(" / ")
                t.code(f"{put}(o, {v}, {div});")
                t.put(" /")
            elif name is not None and name.kind == "ENUM" and name.values is not None:
                var = f"{name.values}_p"
                self.p_arrays[var] = self.p_values[name.values]
                text = Text()
                text.put(" / ")
                text.code(f"ucddl_put(o, {var}[{v}]);")
                text.put(" /")
                t.block(f"if ((uint64_t){v} < {name.arg} && {var}[{v}] != NULL)", text)
            return
        num = Text()
        num.code(f"{put}(o, {v}, {div});")
        if name is None or name.kind != "ENUM" or name.values is None:
            t.add(num)
            return
        var = f"{name.values}_p"
        self.p_arrays[var] = self.p_values[name.values]
        quote = '\\"' if form == "json" else ""
        text = Text()
        text.put(quote)
        text.code(f"ucddl_put(o, {var}[{v}]);")
        text.put(quote)
        test = f"(uint64_t){v} < {name.arg} && {var}[{v}] != NULL"
        t.either(test, text, num, f"!({test})")

    def p_fixed(self, t, form, x, name):
        """A value that the structure does not have."""
        data = x.kind.data
        major, n, rest = self.p_head(data)
        if major in (0, 1):
            v = n if major == 0 else -1 - n
            e = self.p_values[name.values][v] if name is not None and name.kind == "ENUM" and 0 <= v < name.arg else None
            if form == "edn":
                t.put(str(v))
                if e is not None:
                    t.put(f" / {e} /")
                    return
            if e is not None:
                t.put(f'\\"{e}\\"' if form == "json" else e)
            else:
                div = name.arg if name is not None and name.kind == "DIV" else 0
                digits = str(abs(v)).rjust(div + 1, "0")
                text = digits[:len(digits) - div] + ("." + digits[len(digits) - div:] if div else "")
                text = text.rstrip("0").rstrip(".") if div else text
                if form != "edn":
                    t.put(("-" if v < 0 else "") + text)
                elif div:
                    t.put(f" / {'-' if v < 0 else ''}{text} /")
        elif major == 2:
            t.put(f'\\"{rest[:n].hex()}\\"' if form == "json" else f"h'{rest[:n].hex()}'")
        elif major == 3:
            t.put(self.p_json_text(rest[:n]))
        elif data[0] in (0xf4, 0xf5, 0xf6):
            t.put({0xf4: "false", 0xf5: "true", 0xf6: "null"}[data[0]])
        elif data[0] in (0xf9, 0xfa, 0xfb) and (form != "json" or name is not None and name.kind == "FLOAT"):
            call = "ucddl_text_float(&d, o->out, o->ctx)" if form == "json" else f"ucddl_text_put_float(&d, {self.P_FORMS[form]}, o->out, o->ctx)"
            t.code("{", '\tstruct ucbor_dec d;', "", f'\tucbor_dec_init(&d, (const uint8_t *)"{c_text(data)}", {len(data)});', f"\t{call};", "}")
        elif form == "json" or data[0] in (0xf9, 0xfa, 0xfb):
            t.put(f'\\"{data.hex()}\\"')
        elif data[0] == 0xf7:
            t.put("undefined")
        else:
            t.put(f"simple({n})")

    def p_list(self, t, form, x, v, own, name, names):
        """Its own array, or a map of pairs."""
        k = x.kind
        pairs = k.kind == "PAIRS"
        name, names = self.p_choose(name, names, "UCBOR_MAP" if pairs else "UCBOR_ARRAY")
        if name is not None and name.kind == "SECRET":
            self.p_secret(t, form)
            return
        if k.bare:
            stop(x.where or "print", "print: items without their own array, not supported yet")
        item = self.p_value_of(self.p_list_row(names))
        i = self.p_var("i")
        body, nests = Text(), []
        fields = self.d_items(x, v, i)
        self.p_d += 1
        if pairs:
            (key, kv, _), (value, vv, vhas) = fields
            vrows = self.d_rows(value, vhas, "s->")
            self.p_key_value(body, form, key, kv)
            self.p_colon(body, form)
            self.p_row(body, form, vrows, 0, vv, vhas, *self.p_start(*item))
            nests.append(self.p_nest_rows(vrows, 0, vv, vhas))
        else:
            for f, iv, ihas in fields:
                irows = self.d_rows(f, ihas, "s->")
                self.p_row(body, form, irows, 0, iv, ihas, *self.p_start(*item))
                nests.append(self.p_nest_rows(irows, 0, iv, ihas))
        self.p_d -= 1
        entries = [self.p_entry(None, body, self.p_or(nests), f"for (uint8_t {i} = 0; {i} < {own}{self.p_limit(k, i)}; {i}++)", i, own)]
        self.p_box(t, form, "{" if pairs else "[", self.p_count(entries), self.p_nests(t, form, entries), 4 if pairs else None,
                   lambda: self.p_items(t, form, entries, item=not pairs))

    def p_key_value(self, t, form, x, v):
        """A key of the structure: put_key() without names, as key_json() or key_word()."""
        h, quote = x.handler, '\\"' if form == "json" else ""
        if form == "edn" and h in ("TSTR", "CSTR"):
            text = f"(const char *){v}.p, {v}.len" if h == "TSTR" else f"{v}, strlen({v})"
            t.code(f"ucddl_put_text(o, {text});")
            return
        if h in ("UINT", "INT", "INT64", "ENUM", "MASK"):
            t.put(quote)
            self.p_num(t, form, v, *self.p_signed(x), None)
            t.put(quote)
        elif h in ("TSTR", "CSTR"):
            text = f"(const char *){v}.p, {v}.len" if h == "TSTR" else f"{v}, strlen({v})"
            self.p_tok(t, form)
            t.code(f"ucddl_put_{'text' if form == 'json' else 'word'}(o, {text});")
        elif h == "MSG" and self.parsed[x.kind.rule][0] in ("CHOICE", "FIRST"):
            cases = Text()
            cases.code(f"switch ({v}.type) {{")
            for alt in self.parsed[x.kind.rule][1]:
                av, aown = self.d_at(f"{v}.", alt)
                if alt.wraps or aown is not None:
                    stop(alt.where or "print", "print: this key, not supported yet")
                one = Text()
                self.p_key_value(one, form, alt, av)
                cases.code(f"case {alt.key}:", *Text.tab(self.p_case(one.render())), "\tbreak;")
            cases.code("default:", "\tbreak;", "}")
            t.add(cases)
        elif h == "MSG" and self.parsed[x.kind.rule][0] == "INNER" and not self.parsed[x.kind.rule][1][0].wraps:
            f = self.parsed[x.kind.rule][1][0]
            self.p_key_value(t, form, f, self.d_at(f"{v}.", f)[0])
        else:
            stop(x.where or "print", f"print: key {h} of a list, not supported yet")

    def p_bits(self, t, form, v, width):
        """Numbers of the bits that are set."""
        i = self.p_var("i")
        body = Text()
        self.p_d += 1
        self.p_tok(body, form)
        self.p_d -= 1
        body.code(f"ucddl_put_u32(o, {i}, 0);")
        entries = [self.p_entry(None, body, "0", f"for (uint8_t {i} = 0; {i} < {width}; {i}++)", None, f"(size_t)({v} != 0)",
                                [f"if (((uint64_t){v} >> {i} & 1) == 0)", "\tcontinue;"])]
        self.p_box(t, form, "[", f"(size_t)({v} != 0)", "0", None, lambda: self.p_items(t, form, entries, item=True))

    # ---- Names ----

    def json_names(self):
        """Every rule of the CDDL that the roots use: what is raw or skipped in C too."""
        self.names_done = {}
        self.names_type = {}
        for rule in [r for r in self.rules if "root" in self.option(r)]:
            self.names_rule(rule)
        self.names_close()
        for rule in [r for r in self.rules if "root" in self.option(r)]:
            if self.is_secret(rule) or not self.names_type[rule] and self.hides(self.rules[rule].type, rule):
                var = self.names_type[rule] = f"{self.struct(rule)}_names"
                self.names_done[var] = [f"static const struct ucddl_name {var}_items[] = {{", "\t{ NULL, { NULL }, 0, UCDDL_N_SECRET, 0 },", "};", "",
                                        f"@{var}@const struct ucddl_names {var} = {{ {var}_items, 1, UCDDL_NAMES_ITEM }};", ""]
        h, c = [], []
        # Parts of something that has no names in the end
        roots = {self.names_type[r] for r in self.rules if "root" in self.option(r)}
        while unused := [v for v in self.names_done if v not in roots
                         and not any(v in re.findall(r"\w+", " ".join(x)) for w, x in self.names_done.items() if w != v)]:
            for v in unused:
                del self.names_done[v]
        for var, lines in self.names_done.items():
            c += lines
        for rule in [r for r in self.rules if "root" in self.option(r)]:
            var, own = self.names_type[rule], f"{self.struct(rule)}_names"
            h.append(f"extern const struct ucddl_names {var or own};")
            if var and var != own:
                h.append(f"#define {own} {var}")        # a tag for example: the names of its content
        return list(dict.fromkeys(h)), c

    @staticmethod
    def untag(type_):
        """The JSON only has the content of a tag. Without the limits and the default."""
        while True:
            t = single(type_)
            if isinstance(t, ast.Tag) and t.typePart:
                type_ = t.typePart
            elif isinstance(t, ast.Operator) and t.name.literal in ("default", "lt", "le", "gt", "ge", "ne", "bits", "and", *SYNTAX):
                type_ = t.type
            elif (inner := parentheses(t)) is not None:
                type_ = inner
            else:
                return type_

    def names_item(self, name, key, type_, where, var):
        """C initializer of a struct ucddl_name."""
        kind, value, arg = "VALUE", "{ NULL }", 0
        type_ = self.untag(type_)
        note, t = dict(self.options.get(where, {})), type_
        # secret and div of a rule: wherever it is used
        while isinstance(x := self.single(t), ast.Typename) and x.name in self.rules and x.name not in self.consts:
            note = self.options.get(x.name, {}) | note
            t = self.untag(self.rules[x.name].type)
        if "secret" in note:
            kind = "SECRET"
        elif "div" in note:
            kind, arg = "DIV", len(note["div"]) - 1
            if self.names_cbor(type_) == ["UCBOR_FLOAT"]:
                stop(where or name, "div: not for a float")
        else:
            t, rule = type_, None
            while isinstance(x := self.single(t), ast.Typename) and x.name in self.rules and x.name not in self.consts:
                rule, t = x.name, self.untag(self.rules[x.name].type)
            if self.repeated(self.single(t)) and rule not in self.boxed:
                rule = None         # options of the values: those of this field
            names = self.alternatives(t) if self.single(t) is None else None
            values = [self.consts[n] for n in names] if names and self.is_enum(names) else [-1]
            if min(values) >= 0 and max(values) < 64:
                kind, arg, value = "ENUM", max(values) + 1, f"{{ .values = {self.names_enum(rule or var, names)} }}"
            elif "UCBOR_FLOAT" in self.names_cbor(type_):
                kind, value = "FLOAT", "{ .put = ucddl_text_float }"
            elif sub := (self.names_rule(rule) if rule else self.names_type_of(t, var, where)):
                value = f"{{ .sub = &{sub} }}"
            elif self.hides(t, rule):
                kind = "SECRET"
        return f"\t{{ {name}, {value}, {key}, UCDDL_N_{kind}, {arg} }},"

    def is_secret(self, rule):
        """This rule, or the one that it is another name of."""
        seen = set()
        while rule in self.rules and rule not in self.consts and rule not in seen:
            if "secret" in self.options.get(rule, {}):
                return True
            seen.add(rule)
            t = self.single(self.untag(self.rules[rule].type))
            rule = t.name if isinstance(t, ast.Typename) else None
        return False

    def hides(self, node, rule, seen=()):
        """Something without a name that has a secret inside."""
        if isinstance(node, ast.Typename):
            if node.name not in self.rules or node.name in self.consts or node.name in seen:
                return False
            return "secret" in self.options.get(node.name, {}) or self.hides(self.rules[node.name].type, node.name, (*seen, node.name))
        if isinstance(node, ast.GroupEntry) and node.key and "secret" in self.options.get(f"{rule}.{getattr(node.key.type, 'name', None)}", {}):
            return True
        return any(self.hides(x, rule, seen) for x in children(node) if not isinstance(x, ast.Memberkey))

    @staticmethod
    def shifts(t):
        """Array without a fixed place for each field."""
        entries = t.groupChoices[0].groupEntries
        maybe = [bool(e.occurrence) or hasattr(e, "together") for e in entries]
        return hasattr(t, "bare") or not isinstance(t, ast.Map) and (
            any(hasattr(e, "tail") or hasattr(e, "unnamed") or getattr(e, "items", False) for e in entries) or any(a and not b for a, b in zip(maybe, maybe[1:])))

    def names_enum(self, rule, names):
        var = f"{self.prefix}_{c_name(rule)}_values"
        texts = [None] * (max(self.consts[n] for n in names) + 1)
        for n in names:
            texts[self.consts[n]] = self.options.get(n, {}).get("json") or self.short(n, True)
        self.names_done.setdefault(var, [f"static const char *const {var}[] = {{", *(f'\t"{t}",' if t else "\tNULL," for t in texts), "};", ""])
        return var

    def names_rule(self, rule):
        """C name of the names of a rule, None if nothing in it has a name."""
        if rule not in self.names_type:
            self.names_type[rule] = f"@{rule}@"     # inside itself: names_close()
            self.names_type[rule] = self.names_type_of(self.rules[rule].type, rule)
        return self.names_type[rule]

    def names_close(self):
        """Recursive rules: their names, now that they are known."""
        def name(rule, seen=()):
            var = self.names_type[rule]
            return var if not var or var[0] != "@" else None if rule in seen else name(var[1:-1], (*seen, rule))

        def row(line):
            if not (m := re.search(r"\{ \.sub = &@(.*?)@ \}", line)):
                return line
            if var := name(m[1]):
                return line.replace(m[0], f"{{ .sub = &{var} }}")
            line = line.replace(m[0], "{ NULL }")
            return line.replace("_N_VALUE", "_N_SECRET") if self.hides(self.rules[m[1]].type, m[1]) else line

        recursive = any("&@" in line for lines in self.names_done.values() for line in lines)
        self.names_done = {var: [row(x) for x in lines] for var, lines in self.names_done.items()}
        self.names_type = {rule: name(rule) for rule in self.names_type}
        # Without any name, except themselves
        empty = set(self.names_done) if recursive else set()
        while more := {v for v in empty if any(x.startswith("\t{") and not ("_N_VALUE" in x and x.startswith("\t{ NULL") and (
                "{ NULL }, " in x or (m := re.search(r"\.sub = &(\w+)", x)) and m[1] in empty)) for x in self.names_done[v])
                or not any("_names_items[]" in x for x in self.names_done[v])}:
            empty -= more
        for v in empty:
            del self.names_done[v]
        self.names_done = {var: [re.sub(r"\{ \.sub = &(\w+) \}", lambda m: "{ NULL }" if m[1] in empty else m[0], x) for x in lines]
                           for var, lines in self.names_done.items()}
        self.names_type = {rule: None if var in empty else var for rule, var in self.names_type.items()}

    def names_type_of(self, type_, rule, where=None):
        type_ = self.untag(type_)
        t, rows, form = self.single(type_), [], None
        if t is None:
            names = [x for x in type_.types if not is_null(x)]
            if len(names) == 1:
                return self.names_type_of(names[0], rule, where)
            rows, form = self.names_choice(names, rule), "CHOICE"
        elif isinstance(t, ast.Typename):
            return self.names_rule(t.name) if t.name in self.rules and t.name not in self.consts else None
        elif (e := self.repeated(t)) and hasattr(e, "bare"):
            return None
        elif e:
            rows, form = [self.names_item("NULL", 0, e.type, f"{where or rule}.value", f"{rule}-item")], "LIST"
        elif isinstance(t, ast.Array) and (rows := self.names_tuple(t, rule)) is not None:
            form = "TUPLE"
        elif isinstance(t, (ast.Map, ast.Array)):
            rows, form = self.names_form(self.names_rows(t, rule) or [], isinstance(t, ast.Map))
        return self.names_add(rule, rows, form)

    def leaves(self, types, rule):
        """(type, place of its options) of a choice and of the choices inside."""
        for x in types:
            place, t = f"{rule}.{x.name}" if isinstance(x, ast.Typename) else None, x
            while isinstance(y := self.single(t), ast.Typename) and y.name in self.rules and y.name not in self.consts \
                    and "secret" not in self.options.get(y.name, {}):
                rule_in, t = y.name, self.rules[y.name].type
            if y is None and not self.is_enum(self.alternatives(t)):
                yield from self.leaves([z for z in t.types if not is_null(z)], rule_in)
            else:
                yield x, place

    def names_choice(self, types, rule):
        """One row for each CBOR type."""
        groups = {}
        for x, place in self.leaves(types, rule):
            for cbor in self.names_cbor(x):
                groups.setdefault(cbor, []).append((x, place))
        rows = []
        for i, (cbor, group) in enumerate(groups.items()):
            items = [self.names_item("NULL", cbor, x, place, f"{rule}-{i}-{j}" if j else f"{rule}-{i}") for j, (x, place) in enumerate(group)]
            if len(set(items)) > 1 and (sub := self.names_merged(group, f"{rule}-{i}-all")) and not any("_N_SECRET" in r for r in items):
                items = [f"\t{{ NULL, {{ .sub = &{sub} }}, {cbor}, UCDDL_N_VALUE, 0 }},"]
            rows.append(self.names_same(items, "NULL", cbor))
        return rows

    def names_merged(self, group, rule):
        """Names of several maps, or of several arrays. None for the other types."""
        all_ = []
        for x, _ in group:
            t = self.untag(x)
            while isinstance(y := self.single(t), ast.Typename) and y.name in self.rules:
                rule_in, t = y.name, self.untag(self.rules[y.name].type)
            if not is_struct(y) or self.repeated(y) or t is x:
                return None
            all_.append((isinstance(y, ast.Map), self.names_rows(y, rule_in)))
        if len({is_map for is_map, _ in all_}) > 1 or any(rows is None for _, rows in all_):
            return None
        merged = {}
        for is_map, rows in all_:
            for i, (key, name, row) in enumerate(rows):
                merged.setdefault(key if is_map else i, []).append((name, row))
        rows = []
        for key, found in merged.items():
            names = {name for name, _ in found}
            name = names.pop() if len(names) == 1 else f'"{self.names_key(key) if is_map else key}"'
            rows.append((key if is_map else b"", name, self.names_same([re.sub(r"^\t\{ \"[^\"]*\",", f"\t{{ @,", r) for _, r in found], "@", 0).replace("@", name, 1)))
        return self.names_add(rule, *self.names_form(rows, is_map))

    @staticmethod
    def names_key(key):
        """Key without a name, as ucddl_print_json() prints it."""
        n = Compiler.span(Kind("FIXED", data=key))[0]
        return str(n) if key[0] < 0x40 else Compiler.names_text(key)

    @staticmethod
    def names_text(key):
        return c_text(json.dumps(key[{24: 2, 25: 3}.get(key[0] & 31, 1):].decode(), ensure_ascii=False)[1:-1].encode())

    def names_same(self, rows, name, key):
        """One row for what can have several forms. What is secret in one of them is secret."""
        if len(set(rows)) == 1:
            return rows[0]
        kind = "SECRET" if any(self.names_secret(r) for r in rows) else "VALUE"
        return f"\t{{ {name}, {{ NULL }}, {key}, UCDDL_N_{kind}, 0 }},"

    def names_secret(self, row, seen=()):
        if "_N_SECRET" in row or any(self.hides(self.rules[r].type, r) for r in re.findall("&@(.*?)@", row)):
            return True
        return any(self.names_secret(" ".join(self.names_done.get(v, [])), (*seen, v)) for v in re.findall(r"&(\w+_names)\b", row) +
                   re.findall(r"\{ (\w+_names)_items,", row) if v not in seen)

    def names_add(self, rule, rows, form):
        if not rows or all("{ NULL }, " in r and "_N_VALUE" in r and r.startswith("\t{ NULL") for r in rows):
            return None
        var = f"{self.prefix}_{c_name(self.options.get(rule, {}).get('name') or rule)}_names"
        count = len(rows) - (form == "KEYS")
        self.names_done[var] = [f"static const struct ucddl_name {var}_items[] = {{", *rows, "};", "",
                                f"@{var}@const struct ucddl_names {var} = {{ {var}_items, {count}, UCDDL_NAMES_{form} }};", ""]
        return var

    def names_rows(self, t, rule):
        """[(key, name, row)] of a structure, None if it has no names."""
        is_map, rows, full = isinstance(t, ast.Map), [], self.same_short(t)
        if len(t.groupChoices) != 1 or self.shifts(t):
            return None             # a row for example: printed as an array
        for e in t.groupChoices[0].groupEntries:
            if hasattr(e, "others"):
                if self.hides(e.type, rule) or "secret" in self.options.get(f"{rule}.{e.key.type.name}.value", {}):
                    stop(f"{rule}.{e.key.type.name}", "secret: the JSON cannot hide it in the other entries of a map, use secret for the fields that have this rule")
                continue
            name = field_name(e.key) if e.key and isinstance(e.key.type, ast.Typename) else None
            group = self.single(e.type)
            if not is_map and name is None and isinstance(group, ast.Typename) and self.group_choice(group.name):
                rows += [(b"", f'"{n}"', f'\t{{ "{n}", {{ NULL }}, 0, UCDDL_N_VALUE, 0 }},') for n in (group.name, f"{group.name}-value")]
            elif name is None or is_map and ((key := self.key(e)) is None or len(key) > 255):
                if not is_map:
                    return None
            else:
                where = f"{rule}.{name}"
                name_json = self.options.get(where, self.options.get(e.key.type.name, {}) if is_map and not hasattr(e.key, "text") else {}).get("json")
                text = None
                if is_map and key[0] >> 5 == 3:
                    # As ucddl_print_json() prints a text
                    text = self.names_text(key)
                json_name = f'"{name_json or text or self.short_key(e.key, is_map and not full)}"'
                row = self.names_item(json_name, 0, e.type, where, f"{rule}-{name}")
                if text is not None and not name_json and "{ NULL }, 0, UCDDL_N_VALUE" in row:
                    continue            # a text is its own name
                rows.append((key if is_map else b"", json_name, row))
        return rows

    def names_tuple(self, t, rule):
        """Rows of an array of items at fixed places then a list, [a: x, 1* y]: one for each item, the last one for those of
        the list. Printed as an array, so without names. None for another array."""
        entries = t.groupChoices[0].groupEntries if len(t.groupChoices) == 1 and not hasattr(t, "bare") else []
        if not entries or not hasattr(entries[-1], "tail"):
            return None
        rows = []
        for e in entries[:-1]:
            group = self.single(e.type)
            if (e.occurrence or hasattr(e, "together") or getattr(e, "items", False) or not e.key or not isinstance(e.key.type, ast.Typename)
                    or isinstance(group, ast.Typename) and self.group_choice(group.name)):
                return None
            name = field_name(e.key)
            rows.append(self.names_item("NULL", 0, e.type, f"{rule}.{name}", f"{rule}-{name}"))
        e = entries[-1]
        name = field_name(e.key)
        item = single(e.type).groupChoices[0].groupEntries[0]
        t = self.single(item.type)
        while isinstance(t, ast.Typename) and t.name in self.rules and t.name not in self.consts:
            t = self.single(self.rules[t.name].type)
        if hasattr(item, "bare") or getattr(item, "items", False) or is_group(t):
            return None             # several items for each one of the list: * (a: x, b: y)
        rows.append(self.names_item("NULL", 0, item.type, f"{rule}.{name}", f"{rule}-{name}"))
        return rows

    def names_form(self, rows, is_map):
        """Rows with their keys, form."""
        keys, rows = [x[0] for x in rows], [x[2] for x in rows]
        if not is_map:
            return rows, "ARRAY"
        form = "MAP" if all(self.small(k) for k in keys) else "KEYS"
        rows = [re.sub(r", 0, (UCDDL_N_\w+, \d+ \},)$", lambda m: f", {len(k) if form == 'KEYS' else k[-1]}, {m[1]}", r)
                for k, r in zip(keys, rows)]
        if form == "KEYS":
            rows.append(f'\t{{ "{c_text(b"".join(keys))}", {{ NULL }}, 0, UCDDL_N_VALUE, 0 }},\t\t// keys')
        return rows, form

    def names_cbor(self, type_):
        """CBOR types."""
        t = self.single(type_)
        while isinstance(t, ast.Typename) and t.name in self.rules:
            type_ = self.rules[t.name].type
            t = self.single(type_)
        numbers = ["UCBOR_UINT", "UCBOR_NINT"]
        if t is None:
            return numbers[:1] if self.is_enum(self.alternatives(type_)) else numbers
        if isinstance(t, ast.Tag):
            return ["UCBOR_TAG"]
        if (inner := parentheses(t)) is not None:
            return self.names_cbor(inner)
        if isinstance(t, ast.Operator):
            return self.names_cbor(t.type)
        if isinstance(t, ast.Map):
            return ["UCBOR_MAP"]
        if isinstance(t, ast.Array):
            return ["UCBOR_ARRAY"]
        if isinstance(t, ast.Range):
            return ["UCBOR_FLOAT"] if is_float(single(t.min)) else numbers
        if (data := literal(t)) is not None:
            return [MAJOR[data[0] >> 5]] if data[0] >> 5 < 4 else ["UCBOR_FLOAT" if data[0] > 0xf8 else "UCBOR_BOOL"]
        if getattr(t, "name", None) in FLOATS:
            return ["UCBOR_FLOAT"]
        return {"uint": numbers[:1], "int": numbers, "number": [*numbers, "UCBOR_FLOAT"], "bool": ["UCBOR_BOOL"], "true": ["UCBOR_BOOL"],
                "bstr": ["UCBOR_BSTR"], "bytes": ["UCBOR_BSTR"], "tstr": ["UCBOR_TSTR"], "text": ["UCBOR_TSTR"]}.get(
                    getattr(t, "name", None), [])

    # ---- Output ----

    def analyse(self):
        """The rules of the roots, parsed, with their structures and their tables. Also for --diff, which writes no C."""
        if not hasattr(self, "d_limits"):
            self.d_limits, self.d_lean, self.d_dec_limits, self.d_relaxed, self.d_in_soft = True, False, True, False, False
        roots = [r for r in self.rules if "root" in self.option(r)]
        if not roots:
            stop("options", "no root")
        self.cut(roots)
        for rule in roots:
            self.message(rule)
        self.check_used()
        return roots, {way: self.reach(r for r in roots if self.option(r)["root"] in ("", way)) for way in ("enc", "dec")}

    def generate(self, name, includes=(), names=False, direct=False, enc_limits=True, lean=False, dec_limits=True, header=None):
        """header: the .c includes header.h, that of the tables, instead of name.h. Its own .h is still returned."""
        if not (enc_limits and dec_limits and not lean or direct):
            stop("options", "--lean, --no-enc-limits, --no-dec-limits: with --direct only")
        if header and not direct:
            stop("options", "--header: with --direct only")
        name = header or name
        for rule in self.rules:
            if "print" in self.option(rule) and ("root" not in self.option(rule) or not direct):
                stop(rule, "print: for a root, with --direct")
        self.d_limits, self.d_lean, self.d_dec_limits, self.d_relaxed, self.d_in_soft = enc_limits and not lean, lean, dec_limits, False, False
        roots, ways = self.analyse()
        for rule in self.done:
            form, fields = self.parsed[rule]
            for f in fields:
                if f.soft and (form not in ("MAP", "KEYS", "OPEN") or f.group or f.guard):
                    stop(f.where or rule, "soft: only for a field of a map, outside of an optional group")
                if f.soft and rule in ways["enc"]:
                    stop(f.where or rule, "soft: for the decoder only, use root=dec")
                if "SOFT" in self.kinds_of(f.kind.items):
                    stop(f.where or rule, "soft: not in a list")
            if rule in ways["dec"] and "CSTR" in self.kinds_of(self.parsed[rule][1]):
                stop(rule, "cstr is for the encoder only: use root=enc")
            if rule not in ways["enc"] & ways["dec"]:
                self.done[rule][0][1] += ": encoder only" if rule in ways["enc"] else ": decoder only"
            if rule in roots and rule in ways["dec"] and any("PTR" in self.kinds_of(self.parsed[r][1]) for r in self.reach([rule])):
                self.done[rule][0][1] += ". The decoder needs ucbor_dec_mem()"
        top = ["// Generated by ucddl.py: do not edit", f"// sha256 {self.sha}", *([f"// direct: calls ucbor, no tables{'; lean' if lean else ''}{'' if enc_limits or lean else '; the encoder does not check the limits'}"
                                                              f"{'' if dec_limits else '; the decoder does not check the limits'}"] if direct else []), ""]
        h = [*top, "#pragma once", "", '#include "ucddl.h"', *(f'#include "{i}"' for i in includes), ""]
        c = [*top, *(["#include <string.h>", ""] if direct else []), f'#include "{name}.h"', *(['#include "ucddl-text.h"'] if names else []), ""]
        if direct:
            c += self.d_code(roots, ways)
            prints, prints_h = self.p_out
            if prints and header:
                stop("options", "print: not with --header, the header of the tables does not declare the printers")
            c += prints
            if prints and not names:
                c.insert(c.index(f'#include "{name}.h"') + 1, '#include "ucddl-text.h"')
            if self.d_groups:
                c.insert(c.index("#include <string.h>"), "#include <stddef.h>")
            for rule, (rule_h, _) in self.done.items():
                s = self.struct(rule)
                at = rule_h.index(f"extern const struct ucddl_msg {s}_msg;")
                rule_h[at:at + 1] = [*([f"bool {s}_enc(struct ucbor_enc *e, const struct {s} *s);"] if rule in roots and rule in ways["enc"] else []),
                                     *([f"bool {s}_dec(struct ucbor_dec *d, struct {s} *s);"] if rule in roots and rule in ways["dec"] else []),
                                     *prints_h.get(rule, [])]
                if rule not in roots:
                    del rule_h[at - 1]          # empty line before
                self.done[rule] = rule_h, []
        else:
            c += self.tables_code(roots, ways)
            # The functions of --direct, on the tables: the caller and the .h do not depend on the mode
            for rule in roots:
                rule_h, s = self.done[rule][0], self.struct(rule)
                at = rule_h.index(f"extern const struct ucddl_msg {s}_msg;") + 1
                for way, x, const in ("enc", "e", "const "), ("dec", "d", ""):
                    if rule in ways[way]:
                        head = f"bool {s}_{way}(struct ucbor_{way} *{x}, {const}struct {s} *s)"
                        rule_h.insert(at, head + ";")
                        at += 1
                        c += [head, "{", f"\treturn ucddl_{way}({x}, &{s}_msg, s);", "}", ""]
        c += self.append_code(direct)
        c += self.stream_code(direct)
        return self.finish(h, c, includes, names)

    def tables_code(self, roots, ways):
        c = ["enum {", *(f"\tK_{k}," for k in self.kinds + self.forms), "};", ""]
        for way, rules in ways.items():
            c += self.handlers(way, rules)
        c += ["static const int32_t lim[] = {",
              *(f"\t{v}," if isinstance(v, str) or INT32[0] < v <= INT32[1] else f"\t(int32_t){v & 2**32 - 1}U," for v in self.lim or [0]), "};", ""]
        c += ["static const struct ucddl_msg *const sub[] = {", *(f"\t{s}," for s in self.sub or ["NULL"]), "};", ""]
        c += ["static const struct ucddl_tables tables = { lim, sub, " +
              ", ".join(way if rules else "NULL" for way, rules in ways.items()) + " };", ""]
        for rule in roots:
            c += [f'_Static_assert(sizeof(struct {self.struct(rule)}) < 65536, "{rule}: more than 64 KB, use a smaller max");']
        c.append("")
        for s in self.sub:
            if re.search("_(item|some|known|wrap[0-9]+)$", s):
                c.insert(c.index("static const struct ucddl_msg *const sub[] = {"), f"static const struct ucddl_msg {s[1:]};")
        return c

    def finish(self, h, c, includes, names):
        """Enums, structures and names."""
        if not includes:
            done = {}           # a constant can be in several ones
            for rule, consts in self.enums.items():
                own = [n for n in consts if n not in done]
                others = [f"// {self.prefix}_{c_name(n)}: ".upper() + f"enum {self.prefix}_{c_name(done[n])}" for n in consts if n in done]
                done |= dict.fromkeys(own, rule)
                h += [LINE, f"// {rule}", "", *others, *([""] if others else [])]
                if own:
                    h += [f"enum {self.prefix}_{c_name(rule)} {{",
                          *(f"\t{self.prefix}_{c_name(n)}".upper() + ("," if [self.consts[x] for x in own] == list(range(len(own)))
                                                                     else f" = {self.consts[n]},") for n in own), "};", ""]
        for rule_h, rule_c in self.done.values():
            h += rule_h
            c += rule_c
        structs = [line for line in h if line.startswith("struct ") and line.endswith("{")]
        if twice := {s for s in structs if structs.count(s) > 1}:
            stop(", ".join(s[7:-2] for s in twice), "two structures with this name: use name=")
        if twice := {f"{self.prefix}_{c_name(r)}" for r in self.enums} & {s[7:-2] for s in structs}:
            stop(", ".join(twice), "also the name of the enum: use name=")
        if names:
            names_h, names_c = self.json_names()
            public = {line.split()[-1].rstrip(";") for line in names_h}
            names_c = [re.sub(r"^@(\w+)@", lambda m: "" if m[1] in public else "static ", line) for line in names_c]
            # Used before their definition, in a loop
            defined, early = set(), []
            for line in names_c:
                early += [v for v in re.findall(r"\.sub = &(\w+)", line) if v not in defined and v not in public]
                if m := re.match(r"(?:static )?const struct ucddl_names (\w+) =", line):
                    defined.add(m[1])
            names_c = [*(f"static const struct ucddl_names {v};" for v in dict.fromkeys(early)), *([""] if early else []), *names_c]
            for var in public - self.names_done.keys():
                print(f"warning: {var}: no names in this root, use NULL", file=sys.stderr)
                names_h = [line for line in names_h if not line.endswith(f" {var};")]
            h += [LINE, "// For ucddl_print_*() and ucddl_text()", "", "struct ucddl_names;", "", *names_h, ""]
            c += [LINE, "", *names_c]
        return "\n".join(h[:-1]) + "\n", "\n".join(c[:-1]) + "\n"

# ---- Another version of the CDDL (--diff) ----
#
# The encoder of a version can write anything in the limits of its CDDL, and a decoder refuses what is outside those of its own. So
# each root is compared in both directions: what a version writes, read by a decoder of the other. A difference is a problem in a
# direction when that decoder may refuse the message. What is not understood is listed as such, never said to be fine.

MAP_FORMS = ("MAP", "KEYS", "OPEN")
ITEM_FORMS = ("ARRAY", "TAIL", "GROUP", "SEQ")
CHOICE_FORMS = ("CHOICE", "FIRST", "SELECT", "INNER", "TAG", "CBOR", "NE")     # the last four: one value, with what is around it
NUMBERS = ("UINT", "INT", "ENUM", "BOOL", "FLOAT", "HALF", "NUMF", "INT64")
STRINGS = ("BSTR", "TSTR", "BYTES", "CSTR")
NAMES = (("UCBOR_UINT", "uint"), ("UCBOR_NINT", "nint"), ("UCBOR_BSTR", "bstr"), ("UCBOR_TSTR", "tstr"), ("UCBOR_ARRAY", "array"),
         ("UCBOR_MAP", "map"), ("UCBOR_TAG", "tag"), ("UCBOR_BOOL", "bool"), ("UCBOR_NULL", "null"), ("UCBOR_FLOAT", "float"))


def limit(low, high):
    if low == high:
        return str(low)
    return f"{low}..{high}" if high != math.inf else f"{low} or more"


def types_text(types):
    return " / ".join(name for t, name in NAMES if t in types) or "nothing"


def fixed_text(data):
    """An encoded item, as in the CDDL."""
    major, info = data[0] >> 5, data[0] & 31
    if major == 7:
        return {0xf4: "false", 0xf5: "true", 0xf6: "null", 0xf7: "undefined"}.get(data[0], data.hex())
    if major == 6:
        return f"#{info}(...)"
    n = info if info < 24 else int.from_bytes(data[1:1 + (1 << info - 24)], "big")
    if major == 1:
        return str(-1 - n)
    if major in (2, 3):
        body = data[len(data) - n:]
        try:
            return f'"{body.decode()}"' if major == 3 and body.decode().isprintable() else body.hex()
        except UnicodeDecodeError:
            return body.hex()
    return str(n)


class Diff:
    """Two versions of the same CDDL. Rules are found by their name: one that was renamed is not compared."""

    def __init__(self, old, new):
        self.old, self.new = old, new

    def roots(self, compiler):
        return [r for r in compiler.rules if "root" in compiler.options.get(r, {})]

    def run(self):
        """(title, problems, not compared, other changes) of each direction."""
        result = []
        for producer, consumer, side in ((self.new, self.old, "new"), (self.old, self.new, "old")):
            self.p, self.c, self.seen = producer, consumer, set()
            self.bad, self.unknown, self.notes = [], [], []
            for rule in self.roots(producer):
                if rule in self.roots(consumer):
                    self.structure(rule, rule, rule)
                else:
                    self.notes.append(f"{rule}: a root only in the {side} version")
            result.append((f"messages of the {side} version, read by a decoder of the other one", self.bad, self.unknown, self.notes))
        return result

    # ---- Texts ----

    @staticmethod
    def show(compiler, k):
        """A kind without what is around it."""
        types = types_text(Diff.types(compiler, k) or ())
        match k.kind:
            case "UINT" | "INT" | "ENUM" | "BOOL":
                if k.values:
                    return f"{types}, one of " + ", ".join(map(str, sorted(k.values)))
                low, high = compiler.span(k)[:2] if k.low is not None else (0, 1)
                types = "int" if k.kind == "INT" and types == "uint / nint" else types
                if (low, high) == ((0, 1) if k.kind == "BOOL" else (0, 2**64 - 1) if k.kind == "UINT" else INT32):
                    return types
                return f"{types} {limit(low, high)}"
            case "FLOAT" | "HALF" | "NUMF":
                low, high = compiler.span(k)[:2]
                return types if (low, high) == (-math.inf, math.inf) else f"{types} {limit(low, high)}"
            case "BSTR" | "TSTR" | "BYTES" | "CSTR":
                low, high = (k.high, k.high) if k.kind == "BYTES" else (k.low or 0, k.high if k.high is not None else math.inf)
                name = 'bstr' if k.kind in ('BSTR', 'BYTES') else 'tstr'
                return name if (low, high) == (0, math.inf) else f"{name} of {limit(low, high)} bytes"
            case "LIST" | "PAIRS":
                low, high = k.low or 0, k.high if k.high is not None else math.inf
                what = " / ".join(Diff.show(compiler, i.kind) for i in k.items)
                return f"[{what}] with {limit(low, high)} items" if k.kind == "LIST" else f"{{ {what} }} with {limit(low, high)} entries"
            case "MSG" | "PTR":
                return Diff.rule(compiler, k.rule)
            case "FIXED":
                return fixed_text(k.data)
            case "RAW":
                return "any item"
            case "TYPED":
                return f"typed array #{k.tag}"
            case "MASK":
                return f"uint .bits {k.high:#b}"
        return k.kind.lower()

    @classmethod
    def rule(cls, compiler, rule):
        """A rule, as a decoder sees it."""
        form, fields = compiler.parsed[rule]
        if form in ("INNER", "TAG", "CBOR", "NE"):
            return cls.wrapped(compiler, fields[0].kind)
        return {"ARRAY": "an array", "TAIL": "an array", "MAP": "a map", "KEYS": "a map", "OPEN": "a map", "GROUP": "a sequence", "SEQ": "a sequence",
                "CHOICE": "a choice", "FIRST": "a choice", "SELECT": "a command"}[form] + f" ({rule})"

    @classmethod
    def wrapped(cls, compiler, k):
        """A kind with its tags, byte strings and null."""
        text = cls.show(compiler, replace(k, wraps=(), null=False))
        for form, number in reversed(k.wraps):
            text = {"TAG": lambda: f"#{number}({text})", "CBOR": lambda: f"bstr .cbor {text})", "SEQ": lambda: f"[{text}]",
                    "NE": lambda: f"{text}, not {fixed_text(number)}"}[form]()
        return text + (", or null" if k.null else "")

    def problem(self, where, p, c):
        self.bad.append(f"{where}: {self.wrapped(self.p, p)} in the messages, {self.wrapped(self.c, c)} for the decoder")

    def unsure(self, where, p, c):
        self.unknown.append(f"{where}: {self.wrapped(self.p, p)} in the messages, {self.wrapped(self.c, c)} for the decoder: not compared")

    # ---- What the encoder of p writes, read by the decoder of c. Two fields ----

    @staticmethod
    def kind(compiler, field):
        """The kind of a field. A list with stream is known to the compiler only: the list that it reads."""
        if field.kind.kind == "RAW" and (stream := compiler.streams.get(field.where.partition(".")[0], {}).get(field.where)):
            _, item, least, most = stream
            return Kind("LIST", least, None if most == "SIZE_MAX" else int(most), items=[Field("value", "0", Kind("MSG", rule=item), where=field.where)])
        return field.kind

    @staticmethod
    def bits(k):
        """A list of numbers stored as bits: the same items in the message."""
        return replace(k, kind="LIST", low=k.count[0], high=k.count[1], count=(), items=[Field("value", "0", Kind("UINT", k.low, k.high))]) \
            if k.kind == "BITS" else k

    @staticmethod
    def types(compiler, k):
        try:
            return compiler.cbor_types(k)
        except KeyError:
            return None                                  # a kind that has no CBOR type of its own

    def kinds(self, p, c, where):
        """May the decoder refuse what the encoder writes for these two fields?"""
        p, c = self.bits(self.kind(self.p, p)), self.bits(self.kind(self.c, c))
        if repr(p) == repr(c):
            return
        if c.kind == "RAW" and not c.wraps:
            return                                      # it takes anything
        if p.kind == "RAW" or c.kind == "RAW":
            return self.unsure(where, p, c)
        null = (lambda k: k.kind == "FIXED" and k.data == SIMPLE["null"])
        if p.kind == c.kind == "FIXED" and not p.null and not c.null:
            return None if p.data == c.data else self.problem(where, p, c)
        if null(p) and c.null:
            return
        if p.null and null(c):
            p = replace(p, null=False)                  # what the message can have besides null
        if p.null and not c.null:
            return self.problem(where, p, c)
        p, c = replace(p, null=False), replace(c, null=False)

        # Tags, byte strings and .ne around
        while p.wraps and c.wraps and p.wraps[0] == c.wraps[0]:
            p, c = replace(p, wraps=p.wraps[1:]), replace(c, wraps=c.wraps[1:])
        if p.wraps or c.wraps:
            return self.problem(where, p, c)

        pk, ck = p.kind, c.kind
        if pk in ("MSG", "PTR") or ck in ("MSG", "PTR"):
            if pk in ("MSG", "PTR") and ck in ("MSG", "PTR"):
                return self.structure(p.rule, c.rule, where)
            return self.problem(where, p, c)
        if pk == "FIXED" or ck == "FIXED":
            # A number or a bool that became one value, one that the decoder takes
            if pk == "FIXED" and ck in NUMBERS and p.data[0] >> 5 in (0, 1, 7) and self.inside(*self.p.span(p), c):
                return
            return self.problem(where, p, c)
        if pk == ck == "TYPED":
            return self.problem(where, p, c) if p.tag != c.tag or not self.inside(*self.p.span(p), c) else None
        if pk == "MASK" or ck == "MASK":
            if pk != ck:
                return self.unsure(where, p, c)
            return self.problem(where, p, c) if p.high & ~c.high else None
        pt, ct = (self.types(compiler, k) for compiler, k in ((self.p, p), (self.c, c)))
        if pt is None or ct is None:
            return self.unsure(where, p, c)
        if pk in ("LIST", "PAIRS") or ck in ("LIST", "PAIRS"):
            if pk != ck or not pt & ct:
                return self.problem(where, p, c)
            if (p.low or 0) < (c.low or 0) or (p.high if p.high is not None else math.inf) > (c.high if c.high is not None else math.inf):
                self.problem(where, p, c)
            for a, b in zip(p.items, c.items):
                self.kinds(a, b, f"{where}.{a.name}")
            return
        if pk in STRINGS and ck in STRINGS:
            if (pk in ("BSTR", "BYTES")) != (ck in ("BSTR", "BYTES")):
                return self.problem(where, p, c)
            low, high = p.low or 0, p.high if p.high is not None else math.inf
            clow, chigh = c.low or 0, c.high if c.high is not None else math.inf
            return self.problem(where, p, c) if low < clow or high > chigh else None
        if pk in NUMBERS and ck in NUMBERS and pt & ct:
            return None if self.inside(*self.p.span(p), c) else self.problem(where, p, c)
        if pt != ct or not pt & ct:
            return self.problem(where, p, c)
        self.unsure(where, p, c)

    def inside(self, low, high, values, c):
        """Is each number of the producer (low, high, values) one that the decoder c takes?"""
        clow, chigh, cvalues = self.c.span(c)
        if values:
            return all(clow <= v <= chigh and (v in cvalues if cvalues else True) for v in values)
        if not clow <= low <= high <= chigh:
            return False
        # A choice in the decoder: a range wider than it has a number that is not in it
        return not cvalues or high - low < len(cvalues) and all(v in cvalues for v in range(low, high + 1))

    # ---- Rules, by their form ----

    def structure(self, pr, cr, where):
        """Two rules: a map, the items of an array, or a choice between values."""
        if (pr, cr) in self.seen:
            return                                      # a rule that contains itself: the difference has to be somewhere else
        self.seen.add((pr, cr))
        pf, cf = self.p.parsed[pr][0], self.c.parsed[cr][0]
        if pf in MAP_FORMS and cf in MAP_FORMS:
            return self.maps(pr, cr)
        if pf in ITEM_FORMS and cf in ITEM_FORMS:
            return self.items(pr, cr, where)
        if pf in CHOICE_FORMS and cf in CHOICE_FORMS:
            return self.choices(pr, cr)
        # A map, an array, a sequence or a choice: not the same kind of item, or not understood
        same = {"MAP": "m", "KEYS": "m", "OPEN": "m", "ARRAY": "a", "TAIL": "a", "GROUP": "s", "SEQ": "s", "CHOICE": "c", "FIRST": "c", "INNER": "v",
                "TAG": "v", "CBOR": "v", "NE": "v"}
        if same[pf] != same[cf] and "c" not in (same[pf], same[cf]):
            return self.problem(where, Kind("MSG", rule=pr), Kind("MSG", rule=cr))
        self.unknown.append(f"{where}: {self.rule(self.p, pr)} in the messages, {self.rule(self.c, cr)} for the decoder: not compared")

    def maps(self, pr, cr):
        def fields(compiler, rule):
            # The encoded key, whoever writes it: a number or a text
            return {(f.data or head(0, int(f.key))): f for f in compiler.parsed[rule][1] if not f.more}

        self.others(pr, cr)
        p, c = fields(self.p, pr), fields(self.c, cr)
        for key, f in c.items():
            g = p.get(key)
            if f.soft:
                continue                                 # refused is as absent there: the message is still taken
            if g is None:
                # Not in the messages: the decoder can do without it, or refuses
                if f.open:
                    self.notes.append(f"{f.where}: the decoder can do without it, the messages do not have it")
                else:
                    self.bad.append(f"{f.where}: the decoder needs it, the message can be without it")
            elif g.open and not f.open:
                self.bad.append(f"{g.where}: the decoder needs it, the message can be without it")
            else:
                self.kinds(g, f, g.where)
        for key, g in p.items():
            if key not in c:
                self.notes.append(f"{g.where}: only in the messages: skipped by the decoder")

    def others(self, pr, cr):
        """The lists of the entries that have no field, by their place: their keys, values and counts."""
        p = [f for f in self.p.parsed[pr][1] if f.more]
        c = [f for f in self.c.parsed[cr][1] if f.more]
        if not p:
            for f in c:
                self.notes.append(f"{f.where}: the decoder can do without these entries, the messages do not have them")
        elif not c:
            for g in p:
                self.notes.append(f"{g.where}: only in the messages: these entries are skipped by the decoder")
        elif len(p) == len(c):
            for g, f in zip(p, c):
                self.kinds(g, f, g.where)
        else:
            self.unknown.append(f"{pr}: {len(p)} lists of other entries in the messages, {len(c)} for the decoder: not compared")

    def items(self, pr, cr, where):
        """The items of an array, or of a sequence, by their place, as long as each one is always one item."""
        pform, pfields = self.p.parsed[pr]
        cform, cfields = self.c.parsed[cr]

        def plain(compiler, f):
            return not f.repeat and not f.tail and compiler.width_kind(f.kind) is not None

        n = 0
        # With optional or repeated items before others, the place of an item is not known: by name from the first one
        if pform in ("GROUP", "SEQ") or cform in ("GROUP", "SEQ"):
            return self.named(pfields, cfields, cform, where, 0)
        while n < len(pfields) and n < len(cfields) and plain(self.p, pfields[n]) and plain(self.c, cfields[n]):
            g, f = pfields[n], cfields[n]
            if f.open:
                # The decoder takes it if it fits: a content that does not fit is as if it were not there
                if not g.open:
                    self.kinds(g, f, g.where)
            elif g.open:
                self.bad.append(f"{g.where}: the decoder needs this item, the message can be without it")
            else:
                self.kinds(g, f, g.where)
            n += 1
        rest_p, rest_c = pfields[n:], cfields[n:]
        if not rest_p and not rest_c:
            return
        if len(rest_p) == len(rest_c) == 1 and rest_p[0].tail and rest_c[0].tail and rest_p[0].kind.kind == rest_c[0].kind.kind == "LIST":
            # The list at the end of an array, without its header
            p, c = rest_p[0].kind, rest_c[0].kind
            if (p.low or 0) < (c.low or 0) or (p.high or math.inf) > (c.high or math.inf):
                self.problem(rest_p[0].where, p, c)
            return self.kinds(p.items[0], c.items[0], f"{rest_p[0].where}.value")
        self.named(rest_p, rest_c, cform, where, n)

    def named(self, rest_p, rest_c, cform, where, n):
        """Optional or repeated items before others, by their name. The decoder takes an item if it fits, and its compiler made sure
        that the item after it does not: a value of the messages that its own field takes is then never taken by another one."""
        pm, cm = {g.name: g for g in rest_p}, {f.name: f for f in rest_c}
        common = [g.name for g in rest_p if g.name in cm]
        if len(pm) < len(rest_p) or len(cm) < len(rest_c) or common != [f.name for f in rest_c if f.name in pm]:
            return self.unknown.append(f"{where}: the items from {n + 1}, in another order: not compared")
        # A list or a repeated item without a minimum can be empty: as an optional one
        empty = (lambda f: f.open or f.is_list and not (f.kind.low or 0))
        for f in rest_c:
            g = pm.get(f.name)
            if g is None:
                if empty(f):
                    self.notes.append(f"{f.where}: the decoder can do without this item, the messages do not have it")
                else:
                    self.bad.append(f"{f.where}: the decoder needs this item, the message can be without it")
            elif empty(g) and not empty(f):
                self.bad.append(f"{g.where}: the decoder needs this item, the message can be without it")
            else:
                self.kinds(g, f, g.where)
        last = max((i for i, g in enumerate(rest_p) if g.name in cm), default=-1)
        for i, g in enumerate(rest_p):
            if g.name in cm:
                continue
            if i > last and cform in ("ARRAY", "TAIL"):
                self.notes.append(f"{g.where}: only in the messages: an item after the others, skipped by the decoder")
            else:
                self.bad.append(f"{g.where}: an item that the decoder does not have")

    def choices(self, pr, cr):
        """Each value of the producer must be one that the decoder takes: one of its choices, or its only one."""
        if self.c.parsed[cr][0] == "SELECT" or self.p.parsed[pr][0] == "SELECT":
            # A command whose content does not fit is UCDDL_UNKNOWN on both sides: no message is refused
            return self.unsure(pr, Kind("MSG", rule=pr), Kind("MSG", rule=cr)) if self.c.parsed[cr][0] != "SELECT" else None
        for g in self.alternatives(self.p, pr):
            saved, self.bad, self.unknown, self.notes, self.seen = (self.bad, self.unknown, self.notes, self.seen), [], [], [], set(self.seen)
            fits = False
            for f in self.alternatives(self.c, cr):
                self.bad, self.unknown, self.notes, self.seen = [], [], [], set(saved[3])
                self.kinds(g, f, g.where)
                fits = not self.bad
                if fits:
                    break
            # What the try that fits found stays, the others are forgotten
            self.bad, self.unknown, self.notes, self.seen = saved[0], saved[1] + (self.unknown if fits else []), saved[2] + (self.notes if fits else []), saved[3]
            if not fits:
                self.bad.append(f"{g.where}: {self.wrapped(self.p, g.kind)} in the messages, not one of the choices of the decoder")

    @staticmethod
    def alternatives(compiler, rule):
        """The fields, or the only value of a rule."""
        form, fields = compiler.parsed[rule]
        return fields if form in ("CHOICE", "FIRST") else fields[:1]


def compare(old, new):
    """(title, problems, not compared, other changes) for each direction. old and new: two Compiler objects, analysed."""
    return Diff(old, new).run()


def diff_main(a, options):
    """--diff: no C is written. Status 1 if a decoder of one version may refuse the messages of the other."""
    old_options = "" if a.diff_options == "-" else Path(a.diff_options).read_text(encoding="utf-8")
    versions = []
    for cddl, opts in ((a.diff, old_options), (a.cddl, options)):
        compiler = Compiler(Path(cddl).read_text(encoding="utf-8"), opts, a.prefix)
        compiler.quiet = True
        compiler.analyse()
        versions.append(compiler)
    text, problems = diff_text(compare(*versions), a.diff, a.cddl)
    print(text, end="")
    return 1 if problems else 0


def diff_text(result, old, new):
    """What --diff prints, and the number of problems."""
    lines = [f"{old} to {new}", ""]
    for title, bad, unknown, notes in result:
        lines += [f"{title}: {len(bad)} problem{'' if len(bad) == 1 else 's'}", *(f"  {x}" for x in bad)]
        if unknown:
            lines += ["  not compared:", *(f"    {x}" for x in unknown)]
        if notes:
            lines += ["  without effect:", *(f"    {x}" for x in notes)]
        lines.append("")
    return "\n".join(lines), sum(len(bad) for _, bad, _, _ in result)


def cmake_dir():
    """The folder of ucddl-config.cmake: the repository, or the copy of it in the Python package."""
    here = Path(__file__).resolve().parent.parent
    if (here / "ucddl-config.cmake").is_file():
        return here
    import importlib.util
    spec = importlib.util.find_spec("ucddl_c")
    if spec is None or not spec.submodule_search_locations:
        stop("--cmake-dir", "the CMake package is not installed: pip install ucddl, or use the repository")
    return Path(list(spec.submodule_search_locations)[0])


class CMakeDir(argparse.Action):
    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        print(cmake_dir())
        parser.exit()


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--cmake-dir", action=CMakeDir, help="print the folder of ucddl-config.cmake, for find_package(ucddl PATHS ...), and stop")
    p.add_argument("cddl", type=Path)
    p.add_argument("options", help="options file, - for none")
    p.add_argument("prefix")
    p.add_argument("-I", dest="includes", action="append", default=[], help="header that has the enums: they are then not generated")
    p.add_argument("-o", dest="out", type=Path, help="without .h nor .c")
    p.add_argument("--names", action="store_true", help="names for ucddl_print_*() and ucddl_text()")
    p.add_argument("--direct", action="store_true", help="code that calls ucbor, without tables nor the generic encoder and decoder")
    p.add_argument("--no-enc-limits", dest="enc_limits", action="store_false",
                   help="with --direct: the encoder does not check the limits of the values, the caller gives valid ones")
    p.add_argument("--lean", action="store_true", help="with --direct: --no-enc-limits, and no check that only refuses a message nothing "
                   "depends on: keys seen twice (the last one wins), end of the maps and arrays (definite lengths only)")
    p.add_argument("--no-dec-limits", dest="dec_limits", action="store_false",
                   help="with --direct: the decoder does not check the limits of the values, only that they fit in C")
    p.add_argument("--header", help="with --direct: no .h, the .c includes HEADER.h, written by the tables with the same CDDL, options, -I "
                   "and --names (without .h)")
    p.add_argument("--diff", type=Path, metavar="OLD.cddl", help="another version of the CDDL: says whether the messages of one are read by "
                   "the decoders of the other. Writes no C. Status 1 if one may be refused")
    p.add_argument("--diff-options", dest="diff_options", default="-", metavar="OLD.options", help="its options file, - for none")
    a = p.parse_args()
    options = "" if a.options == "-" else Path(a.options).read_text(encoding="utf-8")
    if a.diff:
        return diff_main(a, options)
    h, c = Compiler(a.cddl.read_text(encoding="utf-8"), options, a.prefix).generate(a.out.name, a.includes, a.names, a.direct, a.enc_limits,
                                                                                  a.lean, a.dec_limits, a.header)
    if not a.header:
        a.out.with_name(a.out.name + ".h").write_text(h, encoding="utf-8")
    a.out.with_name(a.out.name + ".c").write_text(c, encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
