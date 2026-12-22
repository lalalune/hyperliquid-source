#!/usr/bin/env python3
"""Compare node #115 0x1568de0 (base build_mode argument summary) with base::build_mode::argument_summary in a harness build.

Usage: compare.py OURS_BINARY [--diff]
Prints sizes, instruction counts, mnemonic LCS and operand-exact LCS (rip displacements and branch/call targets masked),
the frame size and the ordered list of call targets of both functions.
"""
import difflib, os, re, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
NODE = os.path.join(ROOT, 'artifacts', 'node', '115', 'hl-node')
START, SIZE = 0x1568de0, 2364


def dis(path, start, end):
    out = subprocess.check_output(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel',
                                   '--start-address=%d' % start, '--stop-address=%d' % end, path], text=True)
    rows = []
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
        if not m:
            continue
        t = m.group(2).split('#')[0].strip()
        t = re.sub(r'<[^>]*>', '', t)
        t = re.sub(r'\[rip[+-]0x[0-9a-f]+\]', '[rip+X]', t)
        if re.match(r'(call|j[a-z]+)\s+[0-9a-f]+', t):
            t = t.split()[0] + ' T'
        rows.append(t.strip())
    return rows


def lcs(a, b):
    return sum(x.size for x in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())


def main():
    ours = sys.argv[1]
    syms = [l.split() for l in subprocess.check_output(['nm', '-S', '--defined-only', ours], text=True).splitlines()
            if 'argument_summary' in l and len(l.split()) == 4]
    addr, size = int(syms[0][0], 16), int(syms[0][1], 16)
    A = dis(NODE, START, START + SIZE)
    B = dis(ours, addr, addr + size)
    ma = [x.split()[0] for x in A]
    mb = [x.split()[0] for x in B]
    print('node bytes %d insns %d | ours bytes %d insns %d' % (SIZE, len(A), size, len(B)))
    print('mnemonic LCS %d / %d' % (lcs(ma, mb), len(A)))
    print('operand-exact LCS %d / %d' % (lcs(A, B), len(A)))
    print('frame node %s | ours %s' % (next(x for x in A if x.startswith('sub    rsp')), next(x for x in B if x.startswith('sub    rsp'))))
    k = '0x2f2f2f2f2f2f2f2f'
    print('inlined slash memrchr (movabs %s) node %d | ours %d' % (k, sum(k in x for x in A), sum(k in x for x in B)))
    if '--diff' in sys.argv:
        sm = difflib.SequenceMatcher(None, ma, mb, autojunk=False)
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op != 'equal':
                print('---', op, i1, j1)
                for x in A[i1:i2]:
                    print('  N', x)
                for x in B[j1:j2]:
                    print('  O', x)


if __name__ == '__main__':
    main()
