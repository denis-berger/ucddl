#!/usr/bin/env python3
# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger
"""What a CDDL adds to the flash of a Cortex-M0+: the measures of docs/direct-code-size.md.

    size-m0.py proto.cddl [proto.options] [--tables] [--syms] [other options of ucddl.py]

Generates the CDDL with --direct (the tables with --tables), and a main.c that calls each root once, from structures in globals. Builds
it with -Os, --gc-sections and newlib-nano, and prints its text + data minus that of an empty program: what ucddl adds, with ucbor,
the functions of the C library that it calls, and the calls. --syms also prints each function and table that is linked, with its size.

Needs arm-none-eabi-gcc. measure() is also for scripts, which can call it from several threads.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = sorted(os.path.join(ROOT, 'src', f) for f in os.listdir(os.path.join(ROOT, 'src')) if f.endswith('.c'))
CFLAGS = ['-mcpu=cortex-m0plus', '-mthumb', '-Os', '-ffunction-sections', '-fdata-sections', '-std=c11', '-I' + os.path.join(ROOT, 'src')]
LDFLAGS = ['-nostartfiles', '--specs=nano.specs', '--specs=nosys.specs', '-Wl,--gc-sections', '-Wl,-e,reset']

_base = None
_lock = threading.Lock()


def _build(files, out):
	subprocess.run(['arm-none-eabi-gcc', *CFLAGS, *files, *LDFLAGS, '-o', out], check=True, capture_output=True, text=True)
	text, data = subprocess.run(['arm-none-eabi-size', out], check=True, capture_output=True, text=True).stdout.split('\n')[1].split()[:2]
	return int(text) + int(data)


def _baseline():
	global _base

	with _lock:
		if _base is None:
			d = tempfile.mkdtemp()
			try:
				with open(os.path.join(d, 'empty.c'), 'w') as f:
					f.write('#include "ucbor.h"\nvolatile int x;\nvoid reset(void) { for (;;) x++; }\n')
				_base = _build([os.path.join(d, 'empty.c')], os.path.join(d, 'empty.elf'))
			finally:
				shutil.rmtree(d)
		return _base


def measure(cddl, options='-', args=('--direct',), syms=False):
	"""Bytes that the CDDL adds, and the output of nm if syms. cddl and options are paths, or the text itself.

	Returns (None, errors of ucddl.py) if the CDDL is refused."""
	d = tempfile.mkdtemp()
	try:
		if not os.path.exists(cddl):
			with open(os.path.join(d, 'p.cddl'), 'w') as f:
				f.write(cddl)
			cddl = os.path.join(d, 'p.cddl')
		if options != '-' and not os.path.exists(options):
			with open(os.path.join(d, 'p.options'), 'w') as f:
				f.write(options)
			options = os.path.join(d, 'p.options')

		gen = os.path.join(d, 'gen')
		r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'ucddl.py'), cddl, options, 'p', '-o', gen, *args],
						   capture_output=True, text=True)
		if r.returncode:
			return None, r.stderr.strip()

		# Each root once: its encoder writes the buffer, its decoder reads it
		with open(gen + '.h') as f:
			roots = re.findall(r'^bool (p_\w+)_(enc|dec)\(\s*struct ucbor_\w+ \*\w*,\s*(?:const )?struct (p_\w+) \*', f.read(), re.M)
		main = ['#include "gen.h"', '', 'uint8_t buf[256];', 'volatile size_t len;']
		calls = []
		for i, (name, way, struct) in enumerate(roots):
			main.append(f'struct {struct} s{i};')
			if way == 'enc':
				calls.append(f'\t\t{{ struct ucbor_enc e; ucbor_enc_init(&e, buf, sizeof(buf)); if ({name}_enc(&e, &s{i})) len = e.len; }}')
			else:
				calls.append(f'\t\t{{ struct ucbor_dec d; ucbor_dec_init(&d, buf, len); if ({name}_dec(&d, &s{i})) len = 1; }}')
		main += ['', 'void reset(void)', '{', '\tfor (;;) {', *calls, '\t}', '}', '']
		with open(os.path.join(d, 'main.c'), 'w') as f:
			f.write('\n'.join(main))

		# Direct code only needs ucbor: the other files are not given, so that they cannot be linked by mistake
		lib = [s for s in SRC if os.path.basename(s).startswith('ucbor')] if '--direct' in args else SRC
		elf = os.path.join(d, 'fw.elf')
		size = _build([os.path.join(d, 'main.c'), gen + '.c', *lib], elf) - _baseline()
		nm = subprocess.run(['arm-none-eabi-nm', '--size-sort', '-S', '-t', 'd', elf], capture_output=True, text=True).stdout if syms else ''
		return size, nm
	finally:
		shutil.rmtree(d)


def main():
	argv = sys.argv[1:]
	if not argv or argv[0] in ('-h', '--help'):
		print(__doc__.strip())
		return 0

	syms   = '--syms' in argv
	tables = '--tables' in argv
	argv   = [a for a in argv if a not in ('--syms', '--tables')]
	cddl   = argv.pop(0)
	opts   = argv.pop(0) if argv and not argv[0].startswith('--') else '-'
	args   = argv + ([] if tables else ['--direct'])

	size, out = measure(cddl, opts, args, syms)
	if size is None:
		print(out, file=sys.stderr)
		return 1
	print(f'{size} B ({"tables" if tables else "direct"})')
	for line in out.splitlines():
		f = line.split()
		if len(f) == 4 and f[2] in 'TtRrDd' and f[3] != 'reset':
			print(f'{int(f[1]):6d}  {f[3]}')
	return 0


if __name__ == '__main__':
	sys.exit(main())
