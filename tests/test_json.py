# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""What is secret is not in the JSON. Same needs as test_ucddl.py."""
import json
import subprocess

import cbor2
import pytest

from test_public import CORE, ucddl

T = cbor2.CBORTag
MAIN = """
#include <stdio.h>
#include "msg.h"
#include "ucddl-text.h"

static void out(void *ctx, char c)
{
	(void)ctx;
	putchar(c);
}

int main(void)
{
	static uint8_t b[1000];
	struct ucbor_dec d;

	ucbor_dec_init(&d, b, fread(b, 1, sizeof(b), stdin));

	return !ucddl_print_json(&d, &t_m_names, out, NULL) || !ucbor_dec_done(&d);
}
"""
PW = "\npw = tstr ;@ secret\n"
MAP = "\nc = { 1 => pw }" + PW
CHOICE = "\nc = pw / int" + PW


@pytest.mark.parametrize("cddl, value, want", [
    # Choice inside a tag, which can be in another choice
    ("m = { 0 => c }" + CHOICE, {0: "hunter2"}, {"k0": "***"}),
    ("m = { 0 => #6.5(c) }" + CHOICE, {0: T(5, "hunter2")}, {"k0": "***"}),
    ("m = { 0 => #6.5(c) }" + CHOICE, {0: T(5, 7)}, {"k0": 7}),
    ("m = { 0 => #6.5(#6.6(c)) }" + CHOICE, {0: T(5, T(6, "hunter2"))}, {"k0": "***"}),
    ("m = { 0 => e }\ne = #6.5(c) / int" + CHOICE, {0: T(5, "hunter2")}, {"k0": "***"}),
    ("m = { 0 => e }\ne = #6.5(c) / int" + CHOICE, {0: 7}, {"k0": 7}),
    ("m = #6.5(c)" + CHOICE, T(5, "hunter2"), "***"),
    # Roots without names
    ("m = bstr .cbor c" + MAP, cbor2.dumps({1: "hunter2"}), "***"),
    ("m = #6.24(bstr .cbor c)" + MAP, T(24, cbor2.dumps({1: "hunter2"})), "***"),
    ("m = [? a: int, b: pw]" + PW, [1, "hunter2"], "***"),
    # Items at fixed places then a list: names by position
    ("m = [\n a: pw,\n 1* b: int ;@ max=3\n]" + PW, ["hunter2", 1, 2], ["***", 1, 2]),
    ("m = [\n a: int,\n 1* pw ;@ max=3\n]" + PW, [1, "hunter2", "x"], [1, "***", "***"]),
    ("m = [\n a: e,\n 1* c ;@ max=3\n]\ne = &(x: 0, y: 1)\nc = [p: int, ? q: pw]" + PW, [1, [2, "hunter2"], [3]],
     ["y", {"p": 2, "q": "***"}, {"p": 3}]),
    ("m = pw" + PW, "hunter2", "***"),
    # Secret as a whole
    ("m = c\nc = { 1 => tstr } ;@ secret", {1: "hunter2"}, "***"),
    ("m = { 1 => tstr } ;@ secret", {1: "hunter2"}, "***"),
    ("m = c" + MAP, {1: "hunter2"}, {"k1": "***"}),
])
def test_secret(tmp_path, capfd, cddl, value, want):
    h, c = ucddl.Compiler(cddl, "m root", "t").generate("msg", names=True)
    assert "use NULL" not in capfd.readouterr().err
    (tmp_path / "msg.h").write_text(h)
    (tmp_path / "msg.c").write_text(c)
    (tmp_path / "main.c").write_text(MAIN)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", f"-I{CORE}",
                    "-o", tmp_path / "x", tmp_path / "main.c", tmp_path / "msg.c", *CORE.glob("*.c")], check=True)
    r = subprocess.run([tmp_path / "x"], input=cbor2.dumps(value), capture_output=True)
    assert r.returncode == 0, r.stderr.decode()
    assert json.loads(r.stdout) == want
