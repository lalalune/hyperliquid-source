#!/usr/bin/env python3
"""Stands in for rustc in sweep.py: runs REAL_RUSTC with -C save-temps and copies every object to CAPDIR."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time

args, real = sys.argv[1:], os.environ['REAL_RUSTC']
if args and os.path.basename(args[0]) == 'rustc':  # Called by cargo as RUSTC_WRAPPER.
    if '/' in args[0] and os.path.realpath(args[0]) != os.path.realpath(__file__):
        real = args[0]
    args = args[1:]


def option(name):
    for i, arg in enumerate(args):
        if arg == name and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith(name + '='):
            return arg[len(name) + 1:]
    return None


emit = option('--emit')
codegen = args and not any(a.startswith('--print') or a in ('-vV', '-Vv', '-V', '--version', '--help', '-') for a in args)
codegen = codegen and (emit is None or 'link' in emit or 'obj' in emit)
if not codegen or option('--crate-type') == 'proc-macro' or option('--crate-name') == 'build_script_build':
    os.execv(real, [real, *args])
folder = Path(option('--out-dir') or os.path.dirname(option('-o') or '') or '.')
# Snapshot the output folder first: the old began=time-1 window copied
# (and for .bc, deleted) files a previous rustc invocation in the same
# folder had written in the last second, as if this invocation made them.
before = {}
if folder.is_dir():
    for path in folder.iterdir():
        try:
            st = path.stat()
        except OSError:
            continue
        before[path] = (st.st_mtime_ns, st.st_size)
run = subprocess.run([real, *args, '-Csave-temps', '--cap-lints=allow'])
for path in folder.iterdir() if folder.is_dir() else ():
    try:
        st = path.stat()
        if before.get(path) == (st.st_mtime_ns, st.st_size):
            continue
        if path.suffix == '.o':
            blob = path.read_bytes()
            (Path(os.environ['CAPDIR']) / f'{hashlib.sha256(blob).hexdigest()[:24]}.o').write_bytes(blob)
        elif path.suffix == '.bc':
            path.unlink()
    except OSError:
        pass
sys.exit(run.returncode if run.returncode >= 0 else 1)
