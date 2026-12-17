#!/usr/bin/env python3
"""Whole-binary reference scan for the #115 block reader helpers (static, MIT).

Scans every byte of .text for E8/E9 rel32 transfers that land on the four helper
entries, and every .rela.dyn addend for an address-taken reference to them.
A byte scan can over-report (an E8 byte inside another instruction); every hit
printed here is also listed by objdump as a call in offline.log.
"""
import re, struct, sys
sys.path.insert(0, 'tools')
from elf_index import sections

TARGET = 'artifacts/node/115/hl-node'
NAMES = {0x2697F20: 'key_prefix', 0x26990D0: 'key', 0x2698F40: 'point', 0x26985D0: 'decode'}


def main():
    data = open(TARGET, 'rb').read()
    secs = {s['name']: s for s in sections(data)}
    text = secs['.text']
    off, va, size = text['offset'], text['address'], text['size']
    hits = 0
    for m in re.finditer(rb'[\xe8\xe9]', data[off:off + size]):
        i = m.start()
        rel = int.from_bytes(data[off + i + 1:off + i + 5], 'little', signed=True)
        dst = va + i + 5 + rel
        if dst in NAMES:
            hits += 1
            print('text %#x %s -> %s' % (va + i, 'call' if data[off + i] == 0xE8 else 'jmp', NAMES[dst]))
    rd = secs['.rela.dyn']
    refs = 0
    for pos in range(rd['offset'], rd['offset'] + rd['size'], 24):
        o, _info, addend = struct.unpack_from('<QQq', data, pos)
        if addend in NAMES:
            refs += 1
            print('rela.dyn %#x -> %s' % (o, NAMES[addend]))
    print('rel32 transfers: %d; .rela.dyn address references: %d' % (hits, refs))
    return 0


sys.exit(main())
