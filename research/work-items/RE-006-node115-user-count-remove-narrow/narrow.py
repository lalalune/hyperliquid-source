#!/usr/bin/env python3
"""0x23f6680 / 0x23f6a30 per-user count decrement on order removal: compare the harness model with node 115
(partial, narrows).

narrow.py            print the target facts (no build)
narrow.py --rebuild  build harness/ into a fresh temporary target directory and compare both compiled
                     instances with both target functions

Paths are relative to the repository root, found from this file. Nothing is executed apart from cargo,
objdump and nm.
"""
import difflib, glob, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
TARGETS = ((0x23f6680, 939), (0x23f6a30, 974))
ROW = re.compile(r'^\s+[0-9a-f]+:\s+(.*)')
JUMP = re.compile(r'^(call|j[a-z]+) .*')
PAD = re.compile(r'^(nop|xchg ax, ax|data16|cs nop)')


def dis(args):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel'] + args,
                         capture_output=True, text=True, check=True).stdout
    return [norm(m.group(1)) for m in map(ROW.match, out.splitlines()) if m]


def norm(t):
    t = re.sub(r'\s*[<#].*', '', t)
    t = re.sub(r'\s+', ' ', t).strip().lower()
    t = t.replace(',', ', ').replace('  ', ' ')
    t = JUMP.sub(lambda m: m.group(1) + ' X', t)
    t = re.sub(r'\[rip[+-]0x[0-9a-f]+\]', '[rip+X]', t)
    t = re.sub(r'\[rip\]', '[rip+X]', t)
    t = re.sub(r'\+0x0\]', ']', t)
    t = re.sub(r'\*1\]', ']', t)
    t = re.sub(r'0xfffffffffffffff0', '-0x10', t)
    if PAD.match(t):
        t = 'nop'
    return t


def target():
    out = []
    for va, size in TARGETS:
        rows = dis(['--start-address=%d' % va, '--stop-address=%d' % (va + size), str(NODE)])
        calls = [r for r in rows if r.startswith('call')]
        print('target', hex(va), hex(va + size), size, 'bytes', len(rows), 'instructions', len(calls), 'calls')
        out.append(rows)
    return out


def rebuild(targets):
    tdir = tempfile.mkdtemp(prefix='user-count-remove-')
    r = subprocess.run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--lib',
                        '--target-dir', tdir, '--', '-Csave-temps', '-Crelocation-model=pie'],
                       cwd=HERE / 'harness', capture_output=True, text=True)
    print('cargo exit', r.returncode)
    if r.returncode:
        print(r.stderr[-2000:])
        return 1
    found = []
    for o in sorted(glob.glob(tdir + '/release/deps/l1-*.rcgu.o')):
        for line in subprocess.run(['nm', '-S', o], capture_output=True, text=True).stdout.splitlines():
            f = line.split()
            if len(f) == 4 and f[2] in 'tT' and '9on_remove' in f[3]:
                found.append((f[3], int(f[1], 16), o))
    assert len(found) == 2, found
    models = [(n, sz, dis(['--disassemble=' + n, o])) for n, sz, o in found]
    for (va, size), rows in zip(TARGETS, targets):
        best = None
        for n, sz, mine in models:
            diff = [d for d in difflib.unified_diff(rows, mine, 'target', 'model', n=0, lineterm='')
                    if d[:1] in '+-' and d[:3] not in ('+++', '---')]
            if best is None or len(diff) < len(best[2]):
                best = (sz, mine, diff)
        sz, mine, diff = best
        print('model for', hex(va), sz, 'bytes', len(mine), 'instructions; target', size, 'bytes', len(rows))
        print('normalized differing lines', len(diff))
        for d in diff:
            print('  ' + d)
    subprocess.run(['rm', '-rf', tdir])
    return 0


if __name__ == '__main__':
    t = target()
    sys.exit(rebuild(t) if '--rebuild' in sys.argv else 0)
