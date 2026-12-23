#!/usr/bin/env python3
"""Static facts about open lane-B functions of node #115 that need no build. Prints the numbers in laneb/README.md.

1. 0x538cd30 and 0x5397b50 (44,573 bytes each): instruction by instruction, which operands differ.
2. 0x3b3a5a0 and 0x3b2db30 (SpotDeployAction from contents): their only callers, and the TokenSpec reader they call.
"""
import collections
import re
import sys
from pathlib import Path

import capstone

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'research/work-items/RE-010-alt-action-deserializers'))
import rebuild  # noqa: E402  (its Image checks the #115 digest and reads .eh_frame)

img = rebuild.Image(rebuild.NODE.read_bytes())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def insns(a):
    return list(md.disasm(img.at(a, img.ends[a] - a), a))


def target(i):
    """absolute address a rel32 branch or rip-relative operand refers to, else None"""
    if i.mnemonic.startswith(('j', 'call')) and i.op_str.startswith('0x'):
        return int(i.op_str, 0)
    m = re.search(r'\[rip ([+-]) 0x([0-9a-f]+)\]', i.op_str)
    return i.address + i.size + (1 if m[1] == '+' else -1) * int(m[2], 16) if m else None


def numbers(s):
    return [int(x, 16) for x in re.findall(r'0x([0-9a-f]+)', s)]


def compare(a, b):
    x, y = insns(a), insns(b)
    assert len(x) == len(y), 'different instruction counts'
    kinds, deltas = collections.Counter(), collections.Counter()
    for p, q in zip(x, y):
        if p.mnemonic != q.mnemonic:
            kinds['other mnemonic'] += 1
        elif p.op_str == q.op_str:
            kinds['same'] += 1
        elif target(p) is not None and target(q) is not None:
            same_rest = re.sub(r'0x[0-9a-f]+', '', p.op_str) == re.sub(r'0x[0-9a-f]+', '', q.op_str)
            kinds['branch or rip-relative referent' if same_rest else 'other'] += 1
        else:
            d = {v - u for u, v in zip(numbers(p.op_str), numbers(q.op_str)) if u != v}
            if len(d) == 1 and re.sub(r'0x[0-9a-f]+', '', p.op_str) == re.sub(r'0x[0-9a-f]+', '', q.op_str):
                kinds['constant offset'] += 1
                deltas[d.pop()] += 1
            else:
                kinds['other'] += 1
    return len(x), kinds, deltas


def callers(f):
    found = []
    for s in img.ends:
        if img.ends[s] - s < 16:
            continue
        for i in insns(s) if f - 0x2000000 < s < f + 0x2000000 else ():
            if i.mnemonic in ('call', 'jmp') and i.op_str == hex(f):
                found.append((s, img.ends[s] - s, i.address - s))
    return found


n, kinds, deltas = compare(0x538cd30, 0x5397b50)
print('0x538cd30 vs 0x5397b50:', img.ends[0x538cd30] - 0x538cd30, img.ends[0x5397b50] - 0x5397b50, 'bytes,', n, 'instructions')
for k, v in sorted(kinds.items()):
    print(f'  {k}: {v}')
print('  constant offset deltas:', ', '.join(f'{d:+#x} x{c}' for d, c in deltas.most_common()))
for f in (0x3b3a5a0, 0x3b2db30, 0x39c76e0):
    print(f'callers of {f:#x} ({img.ends[f] - f} bytes):', ', '.join(f'{s:#x} ({size} B) +{at:#x}' for s, size, at in callers(f)))
