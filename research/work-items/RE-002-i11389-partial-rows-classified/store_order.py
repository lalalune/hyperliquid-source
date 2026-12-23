#!/usr/bin/env python3
"""Show that rows 0x298d2f0 and 0x298e150 differ from their candidates only in the order of two stores.

Run from the repository root. Reads the #115 binary and the registered candidate bodies; prints every
instruction pair whose operands differ (rip-relative operands and direct call/jump displacements are
relocation fields and are skipped), and checks that the differing pair is the same two stores swapped.
"""
import sys
sys.path.insert(0, 'tools')
from elf_index import sections
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

RAW = open('artifacts/node/115/hl-node', 'rb').read()
(TEXT,) = [s for s in sections(RAW) if s['name'] == '.text']
SRC = open('research/work-items/RE-002-i3929-harness-same-extent-wave2/bodies.bin', 'rb').read()
ROWS = [(0x298d2f0, 1719, 45676, 20), (0x298e150, 1710, 47395, 32)]
md = Cs(CS_ARCH_X86, CS_MODE_64)
ok = True
for start, length, off, n in ROWS:
    a = RAW[TEXT['offset'] + start - TEXT['address']:][:length]
    b = SRC[off:off + length]
    A = list(md.disasm(a, 0)); B = list(md.disasm(b, 0))
    same_mnem = [x.mnemonic for x in A] == [y.mnemonic for y in B]
    diffs = [i for i, (x, y) in enumerate(zip(A, B)) if x.op_str != y.op_str and 'rip' not in x.op_str
             and not (x.mnemonic == 'call' or x.mnemonic.startswith('j'))]
    print(hex(start), 'insns', len(A), len(B), 'mnemonics_equal', same_mnem, 'FixedBytes len in r8d call', n)
    for i in diffs:
        print('  +%#x %s %s | %s %s' % (A[i].address, A[i].mnemonic, A[i].op_str, B[i].mnemonic, B[i].op_str))
    swapped = (len(diffs) == 2 and diffs[1] == diffs[0] + 1
               and A[diffs[0]].op_str == B[diffs[1]].op_str and A[diffs[1]].op_str == B[diffs[0]].op_str)
    print('  two adjacent stores swapped:', swapped)
    ok = ok and same_mnem and swapped
print('RESULT', 'store-order' if ok else 'other')
sys.exit(0 if ok else 1)
