# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""The Python package, and the CMake package that it carries: a project built against the wheel, against the repository with
find_package(), and as a submodule with add_subdirectory() as before. Needs CMake, a C compiler, and pip to build the wheel.

    pip install pytest
"""
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

HERE = Path(__file__).parent
REPO = HERE.parent

CDDL = "m = { 0 => uint .size 2, ? 1 => tstr .size (0..8) } ;@ root\n"

MAIN = r"""
#include <stdio.h>
#include "m-msg.h"

int main(void)
{
	uint8_t          buf[32];
	struct ucbor_enc e;
	struct ucbor_dec d;
	struct p_m       a = { .k0 = 300, .k1 = { (const uint8_t *)"abc", 3 } }, b;

	ucbor_enc_init(&e, buf, sizeof(buf));
	if (!p_m_enc(&e, &a))
		return 1;
	ucbor_dec_init(&d, buf, e.len);
	if (!p_m_dec(&d, &b) || !ucbor_dec_done(&d))
		return 2;
	printf("%u %.*s\n", b.k0, (int)b.k1.len, (const char *)b.k1.p);
	return 0;
}
"""

# How the project finds ucddl: @FIND@ is replaced
PROJECT = """
cmake_minimum_required(VERSION 3.20)
project(app C)
set(CMAKE_C_STANDARD 11)
@FIND@
ucddl_generate(m.cddl - p m-msg)
add_executable(app main.c m-msg.c)
target_link_libraries(app @TARGET@)
"""

PACKAGE = """
execute_process(COMMAND "@PYTHON@" "@COMMAND@" --cmake-dir OUTPUT_VARIABLE UCDDL_DIR OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
find_package(ucddl CONFIG REQUIRED PATHS ${UCDDL_DIR} NO_DEFAULT_PATH)
"""


def build(tmp, find, target="ucddl::ucddl", env=None):
    """Configures, builds and runs the project: its output."""
    src = tmp / "app"
    src.mkdir()
    (src / "m.cddl").write_text(CDDL)
    (src / "main.c").write_text(MAIN)
    (src / "CMakeLists.txt").write_text(PROJECT.replace("@FIND@", find).replace("@TARGET@", target))
    out = tmp / "build"
    run = {"check": True, "capture_output": True, "text": True, "env": env}
    subprocess.run(["cmake", "-S", src, "-B", out], **run)
    subprocess.run(["cmake", "--build", out], **run)
    # Written next to the CDDL, as in the repository
    assert (src / "m-msg.h").is_file()
    return subprocess.run([out / "app"], **run).stdout


@pytest.fixture(scope="module")
def wheel(tmp_path_factory):
    """The wheel, unpacked: as pip installs it in site-packages."""
    tmp = tmp_path_factory.mktemp("wheel")
    made = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "-q", "-w", tmp, REPO], capture_output=True, text=True)
    if made.returncode:
        pytest.skip(f"pip cannot build the wheel here: {made.stderr.strip().splitlines()[-1:]}")
    site = tmp / "site"
    with zipfile.ZipFile(next(tmp.glob("ucddl-*.whl"))) as z:
        z.extractall(site)
    return site


def test_wheel(wheel):
    """What CMake needs, in the same layout as the repository."""
    for f in ["ucddl.py", "ucddl_c/CMakeLists.txt", "ucddl_c/ucddl-config.cmake", "ucddl_c/tools/ucddl.cmake", "ucddl_c/tools/ucddl.py",
              "ucddl_c/tools/cddlparser/parser.py", *(f"ucddl_c/src/{x.name}" for x in (REPO / "src").iterdir())]:
        assert (wheel / f).is_file(), f
    # The copy that CMake runs is the compiler itself
    assert (wheel / "ucddl_c/tools/ucddl.py").read_bytes() == (REPO / "tools/ucddl.py").read_bytes()


def test_cmake_dir(wheel):
    env = {**os.environ, "PYTHONPATH": f"{wheel}{os.pathsep}{REPO / 'tools'}"}     # cddlparser: from PyPI once installed
    out = subprocess.run([sys.executable, wheel / "ucddl.py", "--cmake-dir"], capture_output=True, text=True, check=True, env=env)
    assert Path(out.stdout.strip()) == wheel / "ucddl_c"
    # In the repository: the repository
    out = subprocess.run([sys.executable, REPO / "tools/ucddl.py", "--cmake-dir"], capture_output=True, text=True, check=True)
    assert Path(out.stdout.strip()) == REPO


def test_project_with_the_wheel(wheel, tmp_path):
    env = {**os.environ, "PYTHONPATH": f"{wheel}{os.pathsep}{REPO / 'tools'}"}
    find = PACKAGE.replace("@PYTHON@", sys.executable).replace("@COMMAND@", str(wheel / "ucddl.py"))
    assert build(tmp_path, find, env=env) == "300 abc\n"


def test_project_with_find_package_in_the_repository(tmp_path):
    """A submodule, found as a package."""
    assert build(tmp_path, f"find_package(ucddl CONFIG REQUIRED PATHS {REPO} NO_DEFAULT_PATH)") == "300 abc\n"


@pytest.mark.parametrize("target", ["ucddl", "ucddl::ucddl"])
def test_project_as_a_submodule(tmp_path, target):
    """As before: add_subdirectory() and include(), with the target ucddl or its alias."""
    if not shutil.which("cmake"):
        pytest.skip("no cmake")
    find = f"add_subdirectory({REPO} ucddl)\ninclude({REPO}/tools/ucddl.cmake)"
    assert build(tmp_path, find, target) == "300 abc\n"
