"""Static owner facts for the five staking finish-line rows of node #115 (no execution).

Prints, per target: FDE extent, direct call/jmp sites, GOT slots that hold its address and the
indirect call sites through them, with the FDE that contains each site; then the receiver facts
used for the owner decisions in README.md.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import numpy as np
import x86_115 as x
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TARGETS = [0x3d73d00, 0x36c8780, 0x3d6fbe0, 0x3c3c260, 0x36c93c0, 0x4224b30]
SNAPSHOT_STEP = 0x36cab90
HAS_QUORUM = 0x36c7f70
MD = Cs(CS_ARCH_X86, CS_MODE_64)
RIP = re.compile(r'\[rip \+ (0x[0-9a-f]+)\]')


def insns(im, fn):
    s, e = im.fde(fn)
    return list(MD.disasm(bytes(im.blob[im.offset(s):im.offset(e)]), s))


def text_range(im):
    sec = im.named['.text']
    return sec['address'], sec['offset'], sec['size']


def scan(im, targets, slots):
    base, off, size = text_range(im)
    d = np.frombuffer(im.blob, dtype=np.uint8, count=size, offset=off).astype(np.int64)
    n = size - 5
    rel = d[1:n + 1] | (d[2:n + 2] << 8) | (d[3:n + 3] << 16) | (d[4:n + 4] << 24)
    rel = np.where(rel >= 2 ** 31, rel - 2 ** 32, rel)
    dest = np.arange(n, dtype=np.int64) + base + 5 + rel
    hits = {}
    for t in set(targets) | set(slots):
        hits[t] = []
        for i in np.nonzero(dest == t)[0]:
            i = int(i)
            op = int(d[i])
            if op in (0xe8, 0xe9):
                hits[t].append((base + i, 'call' if op == 0xe8 else 'jmp'))
            elif op == 0x15 and i > 0 and int(d[i - 1]) == 0xff:
                hits[t].append((base + i - 1, 'call*'))
    return hits


def main():
    im = x.load_image()
    rel = im.relative()
    slots = {t: sorted(s for s, a in rel.items() if a == t) for t in TARGETS}
    allslots = [s for v in slots.values() for s in v]
    hits = scan(im, TARGETS, allslots)
    for t in TARGETS:
        s, e = im.fde(t)
        print('target %s fde %s..%s size %d' % (hex(t), hex(s), hex(e), e - s))
        for va, kind in sorted(hits[t]):
            print('  direct %s at %s in fde %s' % (kind, hex(va), hex(im.fde(va)[0])))
        for slot in slots[t]:
            print('  got slot %s' % hex(slot))
            for va, kind in sorted(hits[slot]):
                print('    %s at %s in fde %s' % (kind, hex(va), hex(im.fde(va)[0])))
        locs = set()
        for i in insns(im, t):
            m = re.search(RIP, i.op_str)
            if m:
                ref = i.address + i.size + int(m.group(1), 16)
                if ref in rel:
                    try:
                        path, line, col = im.location(ref, rel)
                    except Exception:
                        continue
                    if path.endswith('.rs'):
                        locs.add('%s:%d:%d' % (path, line, col))
        print('  locations %s' % (sorted(locs) or ['none']))
    print('receivers')
    for t in (0x36c8780,):
        for slot in slots[t]:
            for va, kind in sorted(hits[slot]):
                ins = insns(im, va)
                k = [n for n, i in enumerate(ins) if i.address == va][0]
                rdi = next((i for i in reversed(ins[:k]) if i.op_str.startswith('rdi,')), None)
                reg = rdi.op_str.split(', ')[1] if rdi else '?'
                prev = next((i for i in reversed(ins[:k]) if i.mnemonic == 'call'), None)
                prevt = prev.op_str if prev else '?'
                origin = next((i for i in reversed(ins[:k]) if i.op_str.startswith(reg + ', [') and i.mnemonic == 'lea'), None)
                print('  %s call at %s rdi=%s set by %s; previous call %s' % (
                    hex(t), hex(va), reg, (origin.mnemonic + ' ' + origin.op_str) if origin else 'none', prevt))
    ins = insns(im, 0x36c93c0)
    entry = [i for i in ins[:16] if i.op_str in ('r14, rsi', 'rbp, rdi')]
    print('  0x36c93c0 entry %s' % ['%s %s' % (i.mnemonic, i.op_str) for i in entry])
    for k, i in enumerate(ins):
        if i.mnemonic == 'call' and i.op_str in (hex(SNAPSHOT_STEP), hex(HAS_QUORUM)):
            rdi = next((j for j in reversed(ins[:k]) if j.op_str.startswith('rdi,')), None)
            print('  0x36c93c0 call %s at %s rdi=%s' % (i.op_str, hex(i.address), rdi.op_str.split(', ')[1] if rdi else '?'))


if __name__ == '__main__':
    main()
