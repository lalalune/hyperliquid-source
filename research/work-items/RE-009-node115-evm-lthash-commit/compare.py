#!/usr/bin/env python3
"""Compare the rebuilt Db::commit with node 115 0x38c3240..0x38c3a91 (2129 B).

Prints the rebuilt size, the normalized instruction diff count (addresses, branch targets,
rip displacements and comments removed) and the line counts of both listings."""
import re, subprocess, sys, difflib

START, END = 0x38c3240, 0x38c3a91


def listing(path, lo, hi):
    out = subprocess.run(['objdump', '-d', '-M', 'intel', '--no-show-raw-insn',
                          '--start-address=%#x' % lo, '--stop-address=%#x' % hi, path],
                         capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r'^ *[0-9a-f]+:\t(.*)$', line)
        if not m:
            continue
        s = m.group(1)
        s = re.sub(r' *'+chr(35)+'.*', '', s)
        s = re.sub(r'[0-9a-f]+ <[^>]*>', 'T', s)
        s = re.sub(r'\[rip\+0x[0-9a-f]+\]', '[rip+X]', s)
        rows.append(s.rstrip())
    return rows


def main():
    rebuilt, node = sys.argv[1], sys.argv[2]
    nm = subprocess.run(['nm', '-S', '--defined-only', rebuilt], capture_output=True, text=True,
                        check=True).stdout
    sym = [l.split() for l in nm.splitlines() if 'Db6commit' in l]
    assert len(sym) == 1, sym
    a, n = int(sym[0][0], 16), int(sym[0][1], 16)
    ours, theirs = listing(rebuilt, a, a + n), listing(node, START, END)
    d = [l for l in difflib.unified_diff(theirs, ours, lineterm='', n=0)
         if l[:1] in '+-' and not l.startswith(('+++', '---'))]
    print('rebuilt %d B vs node %d B; diff lines %d; node %d insns; rebuilt %d insns'
          % (n, END - START, len(d), len(theirs), len(ours)))


if __name__ == '__main__':
    main()
