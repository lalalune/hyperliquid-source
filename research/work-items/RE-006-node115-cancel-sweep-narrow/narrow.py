#!/usr/bin/env python3
'''0x23e8000 / 0x23e8450 reason-12 cancel sweep: compare the harness model with node 115 (partial, narrows).

narrow.py            print the target facts (no build)
narrow.py --rebuild  build harness/ into a fresh temporary target directory and compare the compiled body

Paths are relative to the repository root, found from this file. Nothing is executed apart from cargo,
objdump and nm.
'''
import difflib, glob, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SWEEP, TWIN, SIZE = 0x23e8000, 0x23e8450, 1094
ROW = re.compile(r'^\s+[0-9a-f]+:\s+(.*)')
JUMP = re.compile(r'^(call|j[a-z]+) .*')
PAD = re.compile(r'^(nop|xchg ax, ax|data16|cs nop)')


def dis(args):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel'] + args,
                         capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = ROW.match(line)
        if m:
            rows.append(norm(m.group(1)))
    return rows


def norm(t):
    t = re.sub(r'\s*[<#].*', '', t)
    t = re.sub(r'\s+', ' ', t).strip().lower()
    t = t.replace(',', ', ').replace('  ', ' ')
    t = JUMP.sub(r'\1 X', t)
    t = re.sub(r'\[rip[+-]0x[0-9a-f]+\]', '[rip+X]', t)
    t = re.sub(r'\[rip\]', '[rip+X]', t)
    t = re.sub(r'\+0x0\]', ']', t)
    if PAD.match(t):
        t = 'nop'
    return t


def target():
    rows = dis(['--start-address=%d' % SWEEP, '--stop-address=%d' % (SWEEP + SIZE), str(NODE)])
    twin = dis(['--start-address=%d' % TWIN, '--stop-address=%d' % (TWIN + SIZE), str(NODE)])
    print('target', hex(SWEEP), hex(SWEEP + SIZE), SIZE, 'bytes', len(rows), 'instructions')
    print('twin', hex(TWIN), hex(TWIN + SIZE), 'normalized listing equal to', hex(SWEEP) + ':', rows == twin)
    calls = [r for r in rows if r.startswith('call')]
    print('target calls', len(calls))
    return rows


def rebuild(rows):
    tdir = tempfile.mkdtemp(prefix='cancel-sweep-')
    r = subprocess.run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--lib',
                        '--target-dir', tdir, '--', '-Csave-temps', '-Crelocation-model=pie'],
                       cwd=HERE / 'harness', capture_output=True, text=True)
    print('cargo exit', r.returncode)
    if r.returncode:
        print(r.stderr[-2000:])
        return 1
    found = []
    for o in sorted(glob.glob(tdir + '/release/deps/book-*.rcgu.o')):
        for line in subprocess.run(['nm', '-S', o], capture_output=True, text=True).stdout.splitlines():
            f = line.split()
            if len(f) == 4 and f[2] == 'T' and ('Sweep' in f[3] or f[3] == 'cancel'):
                found.append((f[3], int(f[1], 16), o))
    for name, size, o in found:
        if name == 'cancel':
            print('model cancel', size, 'bytes; 0x23e33b0 is 708')
    sw = [x for x in found if 'Sweep' in x[0]]
    assert len(sw) == 1, sw
    name, size, o = sw[0]
    mine = dis(['--disassemble=' + name, o])
    print('model sweep', size, 'bytes', len(mine), 'instructions; target', SIZE, 'bytes', len(rows))
    diff = [d for d in difflib.unified_diff(rows, mine, 'target', 'model', n=0, lineterm='')
            if d[:1] in '+-' and d[:3] not in ('+++', '---')]
    print('normalized differing lines', len(diff))
    for d in diff:
        print('  ' + d)
    subprocess.run(['rm', '-rf', tdir])
    return 0


if __name__ == '__main__':
    rows = target()
    sys.exit(rebuild(rows) if '--rebuild' in sys.argv else 0)
