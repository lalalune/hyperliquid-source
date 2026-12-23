"""Owner fix for three QuorumStatus derive windows (issue 3912 review item, 2026-12-23).

RE-010-alt-action-deserializers registered 0x288a160, 0x535af40 (rmp_serde visit_enum of the QuorumStatus<V> derive) and
0x289be20 (serde_json QuorumStatus<V>::deserialize) as foundation with dependency vendored-crates and the default label
'caller not established'. Their compiled source symbols name the QuorumStatus derive; RE-001 type-owners.tsv gives
QuorumStatus to abci (reviewed); the RE-001 rule 'Dependency tag on derived code' gives derived code to the type owner
without a dependency tag. The two visit_enum copies pass the literal 'VoteGlobalAction' (lea rdx) to the inlined
V::deserialize, so V = VoteGlobalAction there.

Without flags: print the checks. --apply: set component abci, drop the dependency tag, set the label in the shard and
append the moves to RE-001 moved-windows.tsv. Run from the repository root.
"""
import csv
import json
import re
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
MOVES = {
    0x288a160: ('visit_enum', 'Deserialize for QuorumStatus<VoteGlobalAction>: __Visitor::visit_enum (rmp_serde)'),
    0x535af40: ('visit_enum', 'Deserialize for QuorumStatus<VoteGlobalAction>: __Visitor::visit_enum (rmp_serde, copy)'),
    0x289be20: ('deserialize', 'Deserialize for QuorumStatus<V>::deserialize (serde_json)'),
}


def literal_loads(rd, start, end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for i in md.disasm(rd(start, end - start), start):
        m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', i.op_str)
        if i.mnemonic == 'lea' and m:
            t = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
            out.append((i.address, t))
    return out


def main():
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as fh:
        blob = fh.read()
        fh.seek(0)
        segs = [(s['p_vaddr'], s['p_offset'], s['p_filesz']) for s in ELFFile(fh).iter_segments() if s['p_type'] == 'PT_LOAD']

    def rd(va, n):
        for v, o, size in segs:
            if v <= va < v + size:
                return blob[o + va - v:o + va - v + n]
        raise KeyError(hex(va))

    with (OWNERS / 'type-owners.tsv').open() as fh:
        owner = {r['type']: r for r in csv.DictReader(fh, delimiter='\t')}['QuorumStatus']
    print('type-owners QuorumStatus:', owner['owner'], owner['basis'])
    assert owner['owner'] == 'component:abci' and owner['basis'] == 'reviewed'
    doc = json.loads(SHARD.read_text())
    live = {w['start']: w for w in doc['windows'] if w.get('target') == 'node115'}
    bad = 0
    for start, (kind, label) in sorted(MOVES.items()):
        w = live[start]
        before = (w['component'], w.get('dependency', ''))
        if before[0] == 'foundation':
            symbol = 'QuorumStatus' in w['label'] and kind in w['label']
        else:
            symbol = w['label'] == label
        lits = [(a, rd(t, 16)) for a, t in literal_loads(rd, w['start'], w['end'])]
        vga = [a for a, s in lits if s == b'VoteGlobalAction']
        ok = symbol and (kind != 'visit_enum' or bool(vga))
        bad += not ok
        print(f'{start:#x} {w["id"]} {w["end"] - w["start"]} B registry {before}; label names QuorumStatus {kind}: {symbol};'
              f' VoteGlobalAction literal at {[hex(a) for a in vga]} -> {"ok" if ok else "FAIL"}')
    print('windows', len(MOVES), 'failed', bad)
    if bad:
        return 1
    if '--apply' in sys.argv:
        rows = []
        for w in doc['windows']:
            if w.get('target') == 'node115' and w['start'] in MOVES and w['component'] == 'foundation':
                rows.append([hex(w['start']), w['id'], w['component'], w.get('dependency', ''), 'abci', '', w['label']])
                w['component'] = 'abci'
                w.pop('dependency', None)
                w['label'] = MOVES[w['start']][1]
        text = SHARD.read_text()
        indent = 1 if text.startswith('{\n ') else None
        SHARD.write_text(json.dumps(doc, indent=indent, separators=(',', ':') if indent is None else None)
                         + ('\n' if text.endswith('\n') else ''))
        with (OWNERS / 'moved-windows.tsv').open('a', newline='') as handle:
            csv.writer(handle, delimiter='\t', lineterminator='\n').writerows(rows)
        print('applied', len(rows))
    return 0


if __name__ == '__main__':
    sys.exit(main())
