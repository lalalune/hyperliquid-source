"""Resolve owner-table leads of A windows from the binary: direct calls (e8), tail jumps (e9) and rip-relative
.rodata strings. Prints, for each lead start, every reference site with the registered window that contains it.

python3 research/work-items/RE-010-node115-action-dispatch-function-inventory/leads.py
"""
import json, struct, bisect, pathlib
from elftools.elf.elffile import ELFFile

ROOT = pathlib.Path(__file__).resolve().parents[3]
BIN = ROOT / 'artifacts/node/115/hl-node'
SHARDS = ROOT / 'research/byte-windows'
LEADS = {0x4d8e0a0: 0x4d8eac8, 0x59227c0: 0x5922998, 0x5086930: 0x5086ab0, 0x507ac50: 0x507add0,
         0x2d55bf0: 0x2d55bf0 + 314, 0x44b6f90: 0x44b6f90 + 130, 0x4dbfd70: 0x4dbfd70 + 275,
         0x556f2c0: 0x556f2c0 + 343, 0x556f420: 0x556f420 + 343}

e = ELFFile(open(BIN, 'rb'))
t = e.get_section_by_name('.text'); b = t['sh_addr']; d = t.data()
ro = e.get_section_by_name('.rodata'); rb = ro['sh_addr']; rd = ro.data()
wins = []
for p in sorted(SHARDS.glob('*.json')):
    j = json.loads(p.read_text())
    for w in (j['windows'] if isinstance(j, dict) else j):
        if w.get('binary', 'node115') in ('node115', None) and 'start' in w:
            s = int(w['start'], 16) if isinstance(w['start'], str) else w['start']
            n = int(w['end'], 16) if isinstance(w['end'], str) else w['end']
            wins.append((s, n, w.get('component'), w.get('dependency'), w.get('label', '')[:70]))
wins.sort(); starts = [w[0] for w in wins]

def owner(a):
    k = bisect.bisect_right(starts, a) - 1
    return wins[k] if k >= 0 and wins[k][1] > a else None

for T in LEADS:
    print('target', hex(T))
    for op, name in ((0xe8, 'call'), (0xe9, 'jmp')):
        i = d.find(bytes([op]))
        while i != -1:
            if i + 5 <= len(d) and b + i + 5 + struct.unpack_from('<i', d, i + 1)[0] == T:
                w = owner(b + i)
                print(' ', name, hex(b + i), (hex(w[0]), w[2], w[3], w[4]) if w else 'unregistered')
            i = d.find(bytes([op]), i + 1)
    seen = {}
    for i in range(T - b, LEADS[T] - b - 7):
        if d[i + 1] == 0x8d and d[i] in (0x48, 0x4c) and (d[i + 2] & 0xc7) == 5:
            A = b + i + 7 + struct.unpack_from('<i', d, i + 3)[0]
            if rb <= A < rb + len(rd):
                seen.setdefault(A, []).append(b + i)
    for A, sites in sorted(seen.items()):
        print('  lea', hex(A), rd[A - rb:A - rb + 16], len(sites), 'sites, first', hex(sites[0]))
