"""First instructions and shape markers of node115 functions (jump tables, atomics, hashbrown group scans, calls).
Usage, from the repository root: python3 research/work-items/RE-012-node115-transport-function-inventory/review_shape.py 0xSTART:SIZE ...
"""
import sys
from collections import Counter

import capstone
from elftools.elf.elffile import ELFFile

with open('artifacts/node/115/hl-node', 'rb') as f:
    text = ELFFile(f).get_section_by_name('.text')
    base = text['sh_addr']
    f.seek(text['sh_offset'])
    blob = f.read(text['sh_size'])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for arg in sys.argv[1:]:
    start, size = (int(x, 0) for x in arg.split(':'))
    ins = list(md.disasm(blob[start - base:start - base + size], start))
    marks = Counter()
    for i in ins:
        if i.mnemonic == 'jmp' and i.op_str in ('rax', 'rcx', 'rdx'):
            marks['indirect jmp (jump table)'] += 1
        if i.op_str.startswith('qword ptr [') and i.mnemonic in ('dec', 'inc') or 'lock' in i.mnemonic:
            marks['lock-prefixed / atomic'] += 1
        if i.mnemonic == 'pmovmskb':
            marks['pmovmskb (hashbrown group scan)'] += 1
        if i.mnemonic == 'call':
            marks['call'] += 1
    print('==', hex(start), size, 'B', len(ins), 'instructions |', dict(marks))
    for i in ins[:20]:
        print('  %#x %s %s' % (i.address, i.mnemonic, i.op_str))
