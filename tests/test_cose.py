# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""COSE messages of other programs, with the CDDL of RFC 9052 as it is. Same needs as test_ucddl.py.

cose.cddl: all the CDDL of RFC 9052. cose.txt: some messages of https://github.com/cose-wg/Examples (public domain), type and CBOR.
"""
from collections.abc import Mapping
from pathlib import Path

import cbor2
import pytest

from test_public import HERE, program

TAGS = {98: "Sign", 18: "Sign1", 96: "Encrypt", 16: "Encrypt0", 97: "Mac", 17: "Mac0"}
ROOTS = [*(f"COSE_{n}_Tagged" for n in TAGS.values()), "COSE_Tagged_Message", "COSE_KeySet", "Sig_structure"]
OPTIONS = "".join(f"{r} root {'max=3' if r == 'COSE_KeySet' else ''}\n" for r in ROOTS) + """
Generic_Headers.k2       max=4
COSE_Sign.signatures     max=3
COSE_Encrypt.recipients  max=3
COSE_Mac.recipients      max=3
COSE_recipient.recipients  max=2
COSE_Key.k4              max=4
"""
MESSAGES = [line.split() for line in (HERE / "cose.txt").read_text().splitlines()]


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    return program(tmp_path_factory.mktemp("cose"), (HERE / "cose.cddl").read_text(), OPTIONS, ROOTS)


def known(v):
    """Without the labels that the CDDL does not name, also in the protected headers."""
    if isinstance(v, cbor2.CBORTag):
        return v.tag, known(v.value)
    if isinstance(v, Mapping):
        return {k: x for k, x in v.items() if k in range(1, 7)}
    if not isinstance(v, (list, tuple)):
        return v
    if len(v) > 1 and isinstance(v[0], bytes) and isinstance(v[1], Mapping):
        return [known(cbor2.loads(v[0])) if v[0] else v[0], *map(known, v[1:])]
    return [known(x) for x in v]


@pytest.mark.parametrize("name, data", MESSAGES, ids=[m[0] for m in MESSAGES])
def test_message(run, name, data):
    data = bytes.fromhex(data)
    v = cbor2.loads(data)
    for root in f"COSE_{TAGS[v.tag]}_Tagged", "COSE_Tagged_Message":
        out = run(root, data)
        if known(v) == (v.tag, [cbor2.loads(x) if i == 0 and x else x for i, x in enumerate(v.value)]):
            assert out == data
        assert known(cbor2.loads(out)) == known(v)
        assert run(root, data[:-1]) is None and run(root, data[1:]) is None


def test_wrong_messages(run):
    good = [b"\xa1\x01\x26", {4: b"11"}, b"text", bytes(64)]
    encode = lambda v, tag=18: cbor2.dumps(cbor2.CBORTag(tag, v))      # noqa: E731
    assert run("COSE_Sign1_Tagged", encode(good)) == encode(good)
    for v in ([b"", {}, None, b""], [b"", {5: b"a"}, b"", b""], [b"", {6: b"a"}, b"", b""], [b"\xa0", {1: "x", 2: [1, "a"], 3: 0}, b"", b""]):
        assert run("COSE_Sign1_Tagged", encode(v)) == encode(v)
    for v in (good[:3], [b"\x01", *good[1:]], [b"\xa0\0", *good[1:]], [good[0], {4: "11"}, *good[2:]], [good[0], {2: []}, *good[2:]], [None, *good[1:]]):
        assert run("COSE_Sign1_Tagged", encode(v)) is None, v
    assert run("COSE_Sign1_Tagged", encode(good, 17)) is None


def test_signed(run):
    """An optional item before others of the same type."""
    for v in ["Signature1", b"\xa1\x01\x26", b"", b"text"], ["Signature", b"", b"\xa1\x01\x26", b"aad", b"text"]:
        assert run("Sig_structure", cbor2.dumps(v)) == cbor2.dumps(v)
        for wrong in v[:3], [*v, b"", b""], ["x", *v[1:]], [*v[:-1], "text"], [v[0], b"\x01", *v[2:]]:
            assert run("Sig_structure", cbor2.dumps(wrong)) is None, wrong


def test_keys(run):
    keys = [{1: 2, 2: b"11", 4: [1, "sign"]}, {1: "x", 3: -7, 5: b"iv"}]
    assert run("COSE_KeySet", cbor2.dumps(keys)) == cbor2.dumps(keys)
    assert run("COSE_KeySet", cbor2.dumps([keys[0] | {-1: 1, -2: b"x"}])) == cbor2.dumps(keys[:1])
    assert run("COSE_KeySet", b"\x80") is None and run("COSE_KeySet", cbor2.dumps(keys * 2)) is None
