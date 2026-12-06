# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""Messages of other programs, with the CDDL of their specifications as it is. Same needs as test_ucddl.py.

edhoc: RFC 9528, messages of RFC 9529. senml: RFC 8428, with its example. suit: draft-ietf-suit-manifest-34, with its examples.
"""
import os
import subprocess

import cbor2
import pytest

from test_random import CORE, HERE, MAIN, ucddl

EDHOC = "message_1 message_2 message_3 message_4 PLAINTEXT_2 PLAINTEXT_3 error info".split()
# Not in the RFC
EDHOC_MORE = """
C_R = bstr / -24..23
map = { ? 4 => bstr, ? 34 => [int, bstr] }
"""
EDHOC_OPTIONS = "".join(f"{r} root\n" for r in EDHOC) + """
message_1.ead       max=3
PLAINTEXT_2.ead     max=3
PLAINTEXT_3.ead     max=3
suites.suites-v0    max=4
error.ERR_INFO      raw
info.length         type=u16
"""
SENML_OPTIONS = "SenML-Pack root max=7\nnumeric.number type=f64\n" + "".join(f"record-v{i}.label skip\n" for i in range(5))
SENML = bytes.fromhex(
    "87a721781b75726e3a6465763a6f773a3130653230373361303130383030363a22fb41d303a15b00106223614120050067766f6c7461676501615602"
    "fb405e066666666666a3006763757272656e74062402fb3ff3333333333333a3006763757272656e74062302fb3ff4cccccccccccda3006763757272"
    "656e74062202fb3ff6666666666666a3006763757272656e74062102f93e00a3006763757272656e74062002fb3ff999999999999aa3006763757272"
    "656e74060002fb3ffb333333333333")
SUIT = "SUIT_Envelope_Tagged SUIT_Directive_Try_Each_Argument".split()
SUIT_OPTIONS = """
SUIT_Envelope_Tagged                     root
SUIT_Directive_Try_Each_Argument         root
SUIT_Directive_Try_Each_Argument.v0      max=4
SUIT_Envelope.suit-integrated-payload-key  skip
SUIT_Envelope.suit-payload-fetch         max=8
SUIT_Envelope.suit-install               max=8
SUIT_Envelope.suit-text                  raw
SUIT_Authentication.v1                   max=2
Generic_Headers.k2                       max=2
COSE_Sign.signatures                     max=2
COSE_Mac.recipients                      raw
SUIT_Manifest.suit-validate              max=8
SUIT_Manifest.suit-load                  max=8
SUIT_Manifest.suit-invoke                max=8
SUIT_Manifest.suit-text                  raw
SUIT_Manifest-suit-payload-fetch.SUIT_Manifest-suit-payload-fetch-v1  max=8
SUIT_Manifest-suit-install.SUIT_Manifest-suit-install-v1              max=8
SUIT_Common.suit-components              max=4 
SUIT_Common.suit-components.value        max=4
SUIT_Common.suit-shared-sequence         max=8
IndexArg.IndexArg-v2                     max=4
# Recursive
SUIT_Shared_Sequence-entry.32                      max=8
SUIT_Directive_Try_Each_Argument_Shared.v0         max=4
SUIT_Directive_Try_Each_Argument_Shared.v0.value   max=8
SUIT_Command_Sequence-entry-suit-directive-run-sequence.v1  max=8
SUIT_Directive_Try_Each_Argument.v0.value  max=8
SUIT_Shared_Sequence-entry-suit-directive-override-parameters.suit-parameter-custom      skip
SUIT_Command_Sequence-entry-suit-directive-override-parameters-v1.suit-parameter-custom  skip
"""


def program(tmp, cddl, options, roots):
    """Function that decodes and encodes: None if it is refused."""
    h, c = ucddl.Compiler(cddl, options, "c").generate("msg", names=True)
    (tmp / "msg.h").write_text(h)
    (tmp / "msg.c").write_text(c)
    (tmp / "main.c").write_text(MAIN % ('#include "msg.h"', " ".join(f"struct c_{r} {r};" for r in roots), ", ".join(f"&c_{r}_msg" for r in roots)))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-Wno-format-security", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    f"-I{CORE}", "-o", tmp / "x", tmp / "main.c", tmp / "msg.c", *CORE.glob("*.c")], check=True)

    def again(root, data, indef=False, **env):
        r = subprocess.run([tmp / "x"], input=f"{'+' * indef}{roots.index(root)} {data.hex()}\n", capture_output=True, text=True,
                           env=os.environ | {k: str(v) for k, v in env.items()})
        assert r.returncode == 0 and r.stdout, r.stderr[-3000:]
        return None if r.stdout == "-\n" else bytes.fromhex(r.stdout)
    return again


def test_optional_before_others(tmp_path):
    """How many items are left, then whether the next one fits."""
    run = program(tmp_path, "m = [? a: uint, (0, b: bool // 1, c: int)]\nn = [? s: tstr .size 2, t: tstr .size 5, ? u: tstr .size 5]",
                  "m root\nm.a type=u8\nm-choice.0 name=b\nn root", ["m", "n"])
    for root, good in ("m", [[0, True], [7, 0, True], [1, 1, 5]]), ("n", [["abcde"], ["abcde", "fghij"], ["ab", "abcde"], ["ab", "abcde", "fghij"]]):
        for v in good:
            assert run(root, cbor2.dumps(v)) == cbor2.dumps(v), v
    for root, bad in ("m", [[], [0], [7], [256, 0, True], [1, 2, 0, True]]), ("n", [["ab"], ["ab", "ab"], ["abcde", "ab"], ["ab", "abcde", "abcde", "abcde"]]):
        for v in bad:
            assert run(root, cbor2.dumps(v)) is None, v


@pytest.fixture(scope="module")
def edhoc(tmp_path_factory):
    return program(tmp_path_factory.mktemp("edhoc"), (HERE / "edhoc.cddl").read_text() + EDHOC_MORE, EDHOC_OPTIONS, EDHOC)


@pytest.fixture(scope="module")
def suit(tmp_path_factory):
    return program(tmp_path_factory.mktemp("suit"), (HERE / "suit.cddl").read_text() + (HERE / "cose.cddl").read_text(), SUIT_OPTIONS, SUIT)


def test_edhoc(edhoc):
    for line in (HERE / "edhoc.txt").read_text().splitlines():
        root, data = line.split()
        data = bytes.fromhex(data)
        assert edhoc(root, data) == data, root
        assert edhoc(root, data[:-1]) is None, root


def test_edhoc_items(edhoc):
    """Additional data: a label, with or without a value."""
    items = lambda *v: b"".join(map(cbor2.dumps, v))        # noqa: E731
    start = 3, [5, 2], b"x" * 32, -24
    for more in (), (1,), (1, b""), (-1, 2, b"a", 3):
        assert edhoc("message_1", items(*start, *more)) == items(*start, *more)
    for more in (b"",), (1, b"", b""), (1, 2, 3, 4), ("a",), (1, "a"):
        assert edhoc("message_1", items(*start, *more)) is None, more
    for wrong in start[:3], (3, [5], *start[2:]), (3, 2, b"", 24), (3, 2, "", 0):
        assert edhoc("message_1", items(*wrong)) is None, wrong


def test_senml(tmp_path):
    run = program(tmp_path, (HERE / "senml.cddl").read_text(), SENML_OPTIONS, ["SenML_Pack"])
    assert cbor2.loads(run("SenML_Pack", SENML)) == cbor2.loads(SENML)          # the integers become floats
    for v in [cbor2.CBORTag(4, [-1, 231])], [2.5, "text"], [True, cbor2.CBORTag(4, [0, -5])]:
        data = cbor2.dumps([{0: "t", {str: 3, bool: 4}.get(type(x), 2): x} for x in v])
        assert run("SenML_Pack", data) == data
    assert run("SenML_Pack", cbor2.dumps([{0: "t", 2: "1"}])) == cbor2.dumps([{0: "t"}])        # wrong content of a choice: none of them
    for wrong in {0: 1}, {6: "1"}, {6: cbor2.CBORTag(4, [0.5, 1])}, {6: cbor2.CBORTag(5, [0, 1])}:
        assert run("SenML_Pack", cbor2.dumps([wrong])) is None, wrong


def test_suit(suit):
    for line in (HERE / "suit.txt").read_text().splitlines():
        data = bytes.fromhex(line)
        assert suit(SUIT[0], data) == data
        assert suit(SUIT[0], data[:-1]) is None


def test_suit_try_each(suit):
    """[2* x, ? nil]"""
    one, two = cbor2.dumps([3, 15]), cbor2.dumps([5, 0, 21, 2, -1, "x", 12, True, 12, [1, 2]])
    for v in [one, two], [two, one, two, None], [one] * 4:
        assert suit(SUIT[1], cbor2.dumps(v)) == cbor2.dumps(v)
    for v in [one], [one, None], [one] * 5, [one, one, None, None], [one, two, 0], [one, b"\x80"], [one, cbor2.dumps([3])], [one, cbor2.dumps([3, 16])], [one, cbor2.dumps([4, 0])]:
        assert suit(SUIT[1], cbor2.dumps(v)) is None, v
