"""Owner fix for two UserAbstraction visitor windows (issue 3912 lead review, 2026-12-23).

0x4d6ae30 (enum visit_bytes, 808 B) and 0x4d6b160 (enum visit_str, 263 B) are registered action-wire. Both load the
.data.rel.ro name array 0x649c238, whose 11 names are the serde names and aliases of UserAbstraction
(d, default, dexAbstraction, e, disabled, i, z, u, unifiedAccount, p, portfolioMargin). RE-001 type-owners.tsv gives
UserAbstraction to exchange (reviewed), and the same visitors in other units are registered exchange (for example
0x23c5330 and 0x3bdd050). The RE-001 derived-code rule gives them to the type owner.

Without flags: print the checks. --apply: set component exchange and the label in the shard and append the moves to
RE-001 moved-windows.tsv. Run from the repository root.
"""
import csv
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
ARRAY = 0x649c238
NAMES = ['d', 'default', 'dexAbstraction', 'e', 'disabled', 'i', 'z', 'u', 'unifiedAccount', 'p', 'portfolioMargin']
MOVES = {
    0x4d6ae30: 'UserAbstraction field visitor visit_bytes (11 names and aliases, VARIANTS 0x649c238)',
    0x4d6b160: 'UserAbstraction field visitor visit_str (11 names and aliases, VARIANTS 0x649c238)',
}


def main():
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as fh:
        blob = fh.read()
        fh.seek(0)
        elf = ELFFile(fh)
        segs = [(s['p_vaddr'], s['p_offset'], s['p_filesz']) for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        sec = elf.get_section_by_name('.rela.dyn')
        raw = blob[sec['sh_offset']:sec['sh_offset'] + sec['sh_size']]
    rel = {}
    for k in range(0, len(raw), 24):
        off, info, add = struct.unpack('<QQq', raw[k:k + 24])
        rel[off] = add

    def rd(va, n):
        for v, o, size in segs:
            if v <= va < v + size:
                return blob[o + va - v:o + va - v + n]
        raise KeyError(hex(va))

    names = []
    for i in range(len(NAMES)):
        slot = ARRAY + 16 * i
        n = struct.unpack('<Q', rd(slot + 8, 8))[0]
        names.append(rd(rel[slot], n).decode())
    print(f'{ARRAY:#x} names {names}')
    assert names == NAMES
    with (OWNERS / 'type-owners.tsv').open() as fh:
        owner = {r['type']: r for r in csv.DictReader(fh, delimiter='\t')}['UserAbstraction']
    print('type-owners UserAbstraction:', owner['owner'], owner['basis'])
    assert owner['owner'] == 'component:exchange' and owner['basis'] == 'reviewed'
    doc = json.loads(SHARD.read_text())
    live = {w['start']: w for w in doc['windows'] if w.get('target') == 'node115'}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = 0
    for start, label in sorted(MOVES.items()):
        w = live[start]
        loads = []
        for i in md.disasm(rd(w['start'], w['end'] - w['start']), w['start']):
            m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', i.op_str)
            if i.mnemonic == 'lea' and m and i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1) == ARRAY:
                loads.append(i.address)
        ok = bool(loads) and w.get('dependency') is None and w['component'] in ('action-wire', 'exchange')
        bad += not ok
        print(f'{start:#x} {w["id"]} {w["end"] - w["start"]} B registry {w["component"]}; lea of {ARRAY:#x} at'
              f' {[hex(a) for a in loads]} -> {"ok" if ok else "FAIL"}')
    print('windows', len(MOVES), 'failed', bad)
    if bad:
        return 1
    if '--apply' in sys.argv:
        text = SHARD.read_text()
        rows = []
        for w in doc['windows']:
            if w.get('target') == 'node115' and w['start'] in MOVES and w['component'] == 'action-wire':
                rows.append([hex(w['start']), w['id'], 'action-wire', '', 'exchange', '', w['label']])
                w['component'] = 'exchange'
                w['label'] = MOVES[w['start']]
        indent = 1 if text.startswith('{\n ') else None
        SHARD.write_text(json.dumps(doc, indent=indent, separators=(',', ':') if indent is None else None, sort_keys=True)
                         + ('\n' if text.endswith('\n') else ''))
        with (OWNERS / 'moved-windows.tsv').open('a', newline='') as handle:
            csv.writer(handle, delimiter='\t', lineterminator='\n').writerows(rows)
        print('applied', len(rows))
    return 0


if __name__ == '__main__':
    sys.exit(main())
