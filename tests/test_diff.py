# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""--diff: another version of the CDDL, against the messages of one read by the decoders of the other.

    pip install pytest
"""
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "tools"))

import ucddl  # noqa: E402

OLD = """
req = {
    0 => uint .size 2,
  ? 1 => tstr .size (1..8),
  ? 2 => [* item],
  ? 3 => -5..5,
    4 => &(a: 0, b: 1, c: 5),
  ? "label" => tstr .size 4,
  ? 6 => #6.1(uint),
  ? 7 => x,
}

item = [s: uint .size 4, ? t: bool]

x = uint / null

arr = [a: uint, ? b: bool, ? c: tstr]

log = [n: uint, * item]

v = uint / tstr

seq = [? a: tstr, b: uint]

rep = [* r: uint, s: tstr]

open = { 0 => uint, * tstr => uint }
"""

OPTIONS = """
req      root
req.k2   max=40
item     root
arr      root
log      root
log.item max=8
v        root
seq      root
rep      root
rep.r    max=4
open     root
open.tstr max=4
"""

NEW = "messages of the new version, read by a decoder of the other one"
OLD_WAY = "messages of the old version, read by a decoder of the other one"


def diff(new=OLD, new_options=OPTIONS, old=OLD, old_options=OPTIONS):
    """{title: lines} and the number of problems."""
    versions = []
    for cddl, opts in ((old, old_options), (new, new_options)):
        compiler = ucddl.Compiler(cddl, opts, "t")
        compiler.quiet = True
        compiler.analyse()
        versions.append(compiler)
    text, problems = ucddl.diff_text(ucddl.compare(*versions), "old", "new")
    sections, title = {}, None
    for line in text.splitlines():
        if line.startswith("messages of"):
            title, sections[title] = line.split(": ")[0], []
        elif line.startswith("  ") and title:
            sections[title].append(line.strip())
    return sections, problems


def changed(old, new, options=OPTIONS):
    return diff(new=OLD.replace(old, new), new_options=options)


# (what changes, in the CDDL or in the options): what is said in each direction. N>O: the new messages read by an old decoder
N, O = NEW, OLD_WAY
SKIPPED, SPARE = "without effect:", "req.k8: only in the messages: skipped by the decoder"
CASES = [
    ("same", lambda: diff(), [], []),
    ("a range wider", lambda: changed("? 3 => -5..5", "? 3 => -100..5"),
     ["req.k3: int -100..5 in the messages, int -5..5 for the decoder"], []),
    ("a range narrower", lambda: changed("? 3 => -5..5", "? 3 => 0..5"),
     [], ["req.k3: int -5..5 in the messages, uint 0..5 for the decoder"]),
    ("a required field added", lambda: changed('? 7 => x,', '? 7 => x,\n    8 => bool,'), [SKIPPED, "req.k8: only in the messages: skipped by the decoder"],
     ["req.k8: the decoder needs it, the message can be without it"]),
    ("an optional field added", lambda: changed('? 7 => x,', '? 7 => x,\n  ? 8 => bool,'), [SKIPPED, "req.k8: only in the messages: skipped by the decoder"],
     [SKIPPED, "req.k8: the decoder can do without it, the messages do not have it"]),
    ("a required field optional", lambda: changed("    0 => uint .size 2", "  ? 0 => uint .size 2"),
     ["req.k0: the decoder needs it, the message can be without it"], []),
    ("a required field removed", lambda: changed("    4 => &(a: 0, b: 1, c: 5),", ""),
     ["req.k4: the decoder needs it, the message can be without it"], [SKIPPED, "req.k4: only in the messages: skipped by the decoder"]),
    ("an optional field removed", lambda: changed('  ? "label" => tstr .size 4,', ""),
     [SKIPPED, "req.label: the decoder can do without it, the messages do not have it"], [SKIPPED, "req.label: only in the messages: skipped by the decoder"]),
    ("a longer text", lambda: changed("tstr .size (1..8)", "tstr .size (1..16)"),
     ["req.k1: tstr of 1..16 bytes in the messages, tstr of 1..8 bytes for the decoder"], []),
    ("a text key: a fixed size", lambda: changed('"label" => tstr .size 4', '"label" => tstr .size 8'),
     ["req.label: tstr of 8 bytes in the messages, tstr of 4 bytes for the decoder"], ["req.label: tstr of 4 bytes in the messages, tstr of 8 bytes for the decoder"]),
    ("another type", lambda: changed("? 3 => -5..5", "? 3 => tstr"),
     ["req.k3: tstr in the messages, int -5..5 for the decoder"], ["req.k3: int -5..5 in the messages, tstr for the decoder"]),
    ("a value of the enum added", lambda: changed("(a: 0, b: 1, c: 5)", "(a: 0, b: 1, c: 5, d: 7)"),
     ["req.k4: uint, one of 0, 1, 5, 7 in the messages, uint, one of 0, 1, 5 for the decoder"], []),
    ("a value of the enum removed", lambda: changed("(a: 0, b: 1, c: 5)", "(a: 0, c: 5)"),
     [], ["req.k4: uint, one of 0, 1, 5 in the messages, uint, one of 0, 5 for the decoder"]),
    ("the tag removed", lambda: changed("? 6 => #6.1(uint)", "? 6 => uint"),
     ["req.k6: uint in the messages, #1(uint) for the decoder"], ["req.k6: #1(uint) in the messages, uint for the decoder"]),
    ("null no longer taken", lambda: changed("? 7 => x,", "? 7 => uint,"),
     [], ["req.k7: uint, or null in the messages, uint for the decoder"]),
    ("max= smaller", lambda: diff(new_options=OPTIONS.replace("max=40", "max=20")),
     [], ["req.k2: [an array (item)] with 0..40 items in the messages, [an array (item)] with 0..20 items for the decoder"]),
    ("max= larger", lambda: diff(new_options=OPTIONS.replace("max=40", "max=60")),
     ["req.k2: [an array (item)] with 0..60 items in the messages, [an array (item)] with 0..40 items for the decoder"], []),
    ("max= for stream", lambda: diff(new_options=OPTIONS.replace("max=40", "stream")),
     ["req.k2: [an array (item)] with 0 or more items in the messages, [an array (item)] with 0..40 items for the decoder"], []),
    ("stream for max=", lambda: diff(old_options=OPTIONS.replace("max=40", "stream")),
     [], ["req.k2: [an array (item)] with 0 or more items in the messages, [an array (item)] with 0..40 items for the decoder"]),
    ("narrower inside the items", lambda: changed("item = [s: uint .size 4", "item = [s: uint .size 2"),
     [], ["item.s: uint 0..4294967295 in the messages, uint 0..65535 for the decoder"]),
    ("the rule of the items: another type", lambda: changed("item = [s: uint .size 4, ? t: bool]", "item = tstr .size 4"),
     ["req.k2.value: tstr of 4 bytes in the messages, an array (item) for the decoder", "item: tstr of 4 bytes in the messages, an array (item) for the decoder",
      "log.item.value: tstr of 4 bytes in the messages, an array (item) for the decoder"],
     ["req.k2.value: an array (item) in the messages, tstr of 4 bytes for the decoder", "item: an array (item) in the messages, tstr of 4 bytes for the decoder",
      "log.item.value: an array (item) in the messages, tstr of 4 bytes for the decoder"]),
    ("an array: an item required at the end", lambda: changed("arr = [a: uint, ? b: bool, ? c: tstr]", "arr = [a: uint, ? b: bool, c: tstr]"),
     [], ["arr.c: the decoder needs this item, the message can be without it"]),
    ("an array: the first item optional", lambda: changed("arr = [a: uint, ? b: bool, ? c: tstr]", "arr = [? a: uint, b: bool, ? c: tstr]"),
     ["arr.a: the decoder needs this item, the message can be without it"], ["arr.b: the decoder needs this item, the message can be without it"]),
    ("an array: an optional item added", lambda: changed("? c: tstr]", "? c: tstr, ? d: bool]"),
     [SKIPPED, "arr.d: only in the messages: an item after the others, skipped by the decoder"],
     [SKIPPED, "arr.d: the decoder can do without this item, the messages do not have it"]),
    ("an array: an optional item removed", lambda: changed(", ? c: tstr]", "]"),
     [SKIPPED, "arr.c: the decoder can do without this item, the messages do not have it"],
     [SKIPPED, "arr.c: only in the messages: an item after the others, skipped by the decoder"]),
    # Optional or repeated items before others: by their name
    ("before others: same", lambda: changed("seq = [? a: tstr, b: uint]", "seq = [? a: tstr, b: uint]"), [], []),
    ("before others: a text shorter", lambda: changed("seq = [? a: tstr, b: uint]", "seq = [? a: tstr .size (0..64), b: uint]"),
     [], ["seq.a: tstr in the messages, tstr of 0..64 bytes for the decoder"]),
    ("before others: a range narrower", lambda: changed("? a: tstr, b: uint]", "? a: tstr, b: uint .size 2]"),
     [], ["seq.b: uint in the messages, uint 0..65535 for the decoder"]),
    ("before others: an optional item added", lambda: changed("seq = [? a: tstr, b: uint]", "seq = [? a: tstr, ? z: bool, b: uint]"),
     ["seq.z: an item that the decoder does not have"], [SKIPPED, "seq.z: the decoder can do without this item, the messages do not have it"]),
    ("before others: the item required", lambda: changed("seq = [? a: tstr, b: uint]", "seq = [a: tstr, ? b: uint]"),
     ["seq.b: the decoder needs this item, the message can be without it"], ["seq.a: the decoder needs this item, the message can be without it"]),
    ("before others: repeated, more", lambda: diff(new_options=OPTIONS.replace("rep.r    max=4", "rep.r    max=9")),
     ["rep.r: [uint] with 0..9 items in the messages, [uint] with 0..4 items for the decoder"], []),
    ("before others: in another order", lambda: changed("seq = [? a: tstr, b: uint]", "seq = [b: uint, ? a: tstr]"),
     ["not compared:", "seq: the items from 1, in another order: not compared"], ["not compared:", "seq: the items from 1, in another order: not compared"]),
    # The other entries of a map
    ("other entries: more", lambda: diff(new_options=OPTIONS.replace("open.tstr max=4", "open.tstr max=8")),
     ["open.tstr: { tstr / uint } with 0..8 entries in the messages, { tstr / uint } with 0..4 entries for the decoder"], []),
    ("other entries: skipped", lambda: diff(new_options=OPTIONS.replace("open.tstr max=4", "open.tstr skip")),
     [SKIPPED, "open.tstr: the decoder can do without these entries, the messages do not have them"],
     [SKIPPED, "open.tstr: only in the messages: these entries are skipped by the decoder"]),
    ("the list at the end of an array: max= larger", lambda: diff(new_options=OPTIONS.replace("log.item max=8", "log.item max=20")),
     ["log.item: [an array (item)] with 0..20 items in the messages, [an array (item)] with 0..8 items for the decoder"], []),
    ("a choice: an alternative added", lambda: changed("v = uint / tstr", "v = uint / tstr / bool"),
     ["v.bool: bool in the messages, not one of the choices of the decoder"], []),
    ("a choice: an alternative removed", lambda: changed("v = uint / tstr", "v = uint"),
     [], ["v.tstr: tstr in the messages, not one of the choices of the decoder"]),
    ("raw in the new version", lambda: diff(new_options="req.k3 raw\n" + OPTIONS),
     ["not compared:", "req.k3: any item in the messages, int -5..5 for the decoder: not compared"], []),
    ("raw in the old version", lambda: diff(old_options="req.k3 raw\n" + OPTIONS),
     [], ["not compared:", "req.k3: any item in the messages, int -5..5 for the decoder: not compared"]),
    ("a root only in the new version", lambda: changed("v = uint / tstr", "v = uint / tstr\n\nw = uint ;@ root"),
     [SKIPPED, "w: a root only in the new version"], []),
]


@pytest.mark.parametrize("name, run, new_to_old, old_to_new", CASES, ids=[c[0] for c in CASES])
def test_diff(name, run, new_to_old, old_to_new):
    sections, problems = run()
    assert sections[N] == new_to_old, sections
    assert sections[O] == old_to_new, sections
    assert problems == count(new_to_old) + count(old_to_new)


def count(lines):
    """The problems: the lines before the first heading."""
    headings = [i for i, x in enumerate(lines) if x in ("not compared:", "without effect:")]
    return headings[0] if headings else len(lines)


def test_notes():
    """What does not refuse a message is said too."""
    sections, _ = changed("? 7 => x,", "? 7 => x,\n  ? 8 => bool,")
    assert sections[NEW] == ["without effect:", "req.k8: only in the messages: skipped by the decoder"]
    assert sections[OLD_WAY] == ["without effect:", "req.k8: the decoder can do without it, the messages do not have it"]


def test_command(tmp_path):
    (tmp_path / "old.cddl").write_text("m = { 0 => uint .size 2, ? 1 => 0..10 } ;@ root\n")
    (tmp_path / "new.cddl").write_text("m = { 0 => uint .size 2, ? 1 => 0..100 } ;@ root\n")
    tool = [sys.executable, str(HERE.parent / "tools" / "ucddl.py")]
    same = subprocess.run([*tool, str(tmp_path / "old.cddl"), "-", "x", "--diff", str(tmp_path / "old.cddl")], capture_output=True, text=True)
    assert same.returncode == 0 and "0 problems" in same.stdout and not list(tmp_path.glob("*.h"))
    other = subprocess.run([*tool, str(tmp_path / "new.cddl"), "-", "x", "--diff", str(tmp_path / "old.cddl")], capture_output=True, text=True)
    assert other.returncode == 1
    assert "m.k1: uint 0..100 in the messages, uint 0..10 for the decoder" in other.stdout
