#!/usr/bin/env python3
"""Rebuild each rejected source form in variants/ and compare its tracked() instances with node 115.

Usage: sweep.py WORKDIR   (WORKDIR must not exist; it holds a copy of this packet and the cargo targets)
Each variant replaces base/src/file_mod_time_tracker.rs in a copy of this packet; the packet's own file is built
as "packet". Builds use rustc 1.95.0 with the packet's Cargo.lock, offline, 16 codegen units, through the fixed
path of the RE-012 engine so that unit ordering is the same as in rebuild.py.
"""
import difflib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
FIXED = Path('/tmp/node115-re012-transport-p01')
TARGETS = (0x1549e20, 0x154a360)
SIZE = 1341


def dis(path, start, end):
    out = subprocess.check_output(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', f'--start-address={start}',
                                   f'--stop-address={end}', str(path)], text=True)
    rows = []
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
        if not m:
            continue
        t = m.group(2).split(chr(35))[0].strip()
        t = re.sub(r'<[^>]*>', '', t)
        t = re.sub(r'\[rip[+-]0x[0-9a-f]+\]', '[rip+X]', t)
        if re.match(r'(call|j[a-z]+)\s+[0-9a-f]+', t):
            t = t.split()[0] + ' T'
        rows.append(t.strip())
    return rows


def lcs(a, b):
    return sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())


def frame(rows):
    return next((r.split(',')[1] for r in rows if r.startswith('sub    rsp,')), None)


def main():
    work = Path(sys.argv[1]).resolve()
    if work.exists():
        sys.exit(f'{work} must be new')
    rel = HERE.relative_to(ROOT)
    copy = work / 'root' / rel
    copy.parent.mkdir(parents=True)
    (work / 'root/src').symlink_to(ROOT / 'src')
    shutil.copytree(HERE / 'base', copy / 'base')
    shutil.copytree(HERE / 'harness', copy / 'harness', ignore=shutil.ignore_patterns('target'))
    nodes = {t: dis(NODE, t, t + SIZE) for t in TARGETS}
    forms = [('packet', HERE / 'base/src/file_mod_time_tracker.rs')] + [(p.stem, p) for p in sorted((HERE / 'variants').glob('*.rs'))]
    FIXED.symlink_to(work / 'root')  # fails if another build is using it
    try:
        for name, path in forms:
            shutil.copyfile(path, copy / 'base/src/file_mod_time_tracker.rs')
            env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
            subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q', '--manifest-path',
                            str(FIXED / rel / 'harness/Cargo.toml')], check=True, env=env, stderr=subprocess.DEVNULL)
            binary = work / 'target/release/tracker-harness'
            syms = [l.split() for l in subprocess.check_output(['nm', '-S', '-C', str(binary)], text=True).splitlines()]
            found = [(int(s[0], 16), int(s[1], 16)) for s in syms if len(s) >= 4 and s[-1].endswith('FileModTimeTracker<T>::tracked')]
            if not found:
                print(f'{name}: no out-of-line tracked() (inlined into its caller)')
            for at, size in found:
                ours = dis(binary, at, at + size)
                best = max(TARGETS, key=lambda t: lcs(nodes[t], ours))
                theirs = nodes[best]
                print(f'{name}: tracked {size} B {len(ours)} insns vs {best:#x} {SIZE} B {len(theirs)} insns, '
                      f'mnemonic LCS {lcs([x.split()[0] for x in theirs], [x.split()[0] for x in ours])}, '
                      f'normalized-equal {lcs(theirs, ours)}, frame {frame(ours)} vs {frame(theirs)}')
    finally:
        FIXED.unlink()


if __name__ == '__main__':
    main()
