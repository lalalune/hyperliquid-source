#!/usr/bin/env python3
"""0x2c3c800 pdi gate handler: compare the harness model with node 115 (partial, narrows).

narrow.py            print the target facts (no build)
narrow.py --rebuild  build harness/ into a fresh temporary target directory and compare the linked body

Paths are relative to the repository root, found from this file. Nothing is executed apart from cargo,
objdump, nm and tools/unwind_compare_115.py.
"""
import difflib, glob, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
START, END = 0x2c3c800, 0x2c3cb7b


def dis(binary, start, end):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', '--start-address=%d' % start,
                          '--stop-address=%d' % end, str(binary)], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r'^\s+[0-9a-f]+:\s+(.*)$', line)
        if m:
            rows.append(norm(m.group(1)))
    return rows


def norm(t):
    t = re.sub(r'\s*[<#].*$', '', t)
    t = re.sub(r'\s+', ' ', t).strip().lower()
    t = t.replace(',', ', ').replace('  ', ' ')
    t = re.sub(r'^(call|j[a-z]+) .*$', r'\1 X', t)
    t = re.sub(r'\[rip[+-]0x[0-9a-f]+\]', '[rip+X]', t)
    return t


def target():
    rows = dis(NODE, START, END)
    print('target', hex(START), hex(END), END - START, 'bytes', len(rows), 'instructions')
    for i, r in enumerate(rows):
        if 'byte ptr [r15+0x42af]' in r:
            print('target dead compare:', r, '| next:', rows[i + 1])
    return rows


def rebuild(rows):
    tdir = tempfile.mkdtemp(prefix='pdi-gate-')
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    r = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--target-dir', tdir],
                       cwd=HERE / 'harness', env=env, capture_output=True, text=True)
    print('cargo exit', r.returncode)
    if r.returncode:
        print(r.stderr[-2000:])
        return 1
    binary = Path(tdir) / 'release/l1'
    sym = [l.split() for l in subprocess.run(['nm', '-S', str(binary)], capture_output=True, text=True).stdout.splitlines()]
    sym = [s for s in sym if len(s) == 4 and s[3].startswith('_ZN2l16handle')]
    assert len(sym) == 1, sym
    a, n = int(sym[0][0], 16), int(sym[0][1], 16)
    mine = dis(binary, a, a + n)
    print('model', sym[0][3], n, 'bytes', len(mine), 'instructions')
    diff = [d for d in difflib.unified_diff(rows, mine, 'target', 'model', n=0, lineterm='') if d[:1] in '+-' and d[:3] not in ('+++', '---')]
    print('normalized differing lines', len(diff))
    for d in diff:
        print('  ' + d)
    for o in sorted(glob.glob(tdir + '/release/deps/l1-*.rcgu.o')):
        names = subprocess.run(['nm', o], capture_output=True, text=True).stdout
        m = re.search(r' T (_ZN2l16handle\S+)', names) or re.search(r' t (_ZN2l16handle\S+)', names)
        if m:
            u = subprocess.run([sys.executable, str(ROOT / 'tools/unwind_compare_115.py'), o, m.group(1), hex(START)],
                               capture_output=True, text=True)
            print('unwind_compare_115.py (compiled object vs target):')
            print(u.stdout.strip())
            break
    subprocess.run(['rm', '-rf', tdir])
    return 0


if __name__ == '__main__':
    rows = target()
    sys.exit(rebuild(rows) if '--rebuild' in sys.argv else 0)
