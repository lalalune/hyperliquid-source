"""l1-shared-lead owner moves (issue 3914, 2026-12-22): print and check the evidence for six Debug formatters moved out of l1-shared.

Each body passes a type-name literal (rip-relative lea into rsi, length in edx) to the core Formatter debug helpers. The type
owner comes from type-owners.tsv. Run from the repository root:
python3 research/work-items/RE-001-node115-function-owners/l1_shared_moves.py
"""
import csv
import re
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

DERIVED = {0x17f5f80: 'node115-p02-decode-17f5f80', 0x2f7b110: 'node115-p02-decode-2f7b110',
           0x47cbfd0: 'node115-p02-decode-47cbfd0', 0x3fe4f20: 'node115-p07-json2b-3fe4f20',
           0x40f88e0: 'node115-p07-json2-40f88e0'}
DERIVE_TYPE = 'RawSignatureTracker'
MOVES = {0x241ea90: 'PriorityRate', 0x2453910: 'PriorityRate', 0x50d8a20: 'PriorityRate', 0x51f5840: 'PriorityRate',
         0x5940be0: 'OrderBuilderInfo', 0x5941770: 'SubBuilder'}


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

    with (HERE / 'type-owners.tsv').open() as fh:
        owners = {r['type']: r for r in csv.DictReader(fh, delimiter='\t')}
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t') if r['window_id'].startswith('node115-fp-w5-l1-shared-')}
    live = {w['id']: w for w in byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for t in sorted(set(MOVES.values())):
        print(f'type-owners {t}: {owners[t]["owner"]} ({owners[t]["basis"]})')
    for start, t in sorted(MOVES.items()):
        insns = list(md.disasm(rd(start, 96), start))
        lea = next(i for i in insns if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip'))
        m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', lea.op_str)
        target = lea.address + lea.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
        mov = next(i for i in insns if i.address > lea.address and i.mnemonic == 'mov' and i.op_str.startswith('edx, '))
        n = int(mov.op_str.split(', ')[1], 0)
        name = rd(target, n).decode()
        row = moved[start]
        w = live[row['window_id']]
        owner = owners[name]['owner'].split(':', 1)[1]
        print(f'{start:#x} {row["window_id"]}: {lea.address:#x} lea rsi -> {target:#x}, {mov.address:#x} mov edx {n} -> {name!r};'
              f' type owner {owner}; moved {row["old_component"]} -> {row["new_component"]}; registry now {w["component"]}')
        assert name == t and owner == row['new_component'] == w['component'] and row['old_component'] == 'l1-shared'
    print('all', len(MOVES), 'checked')
    check_derived(blob, segs, rd, owners, md, live)


def check_derived(blob, segs, rd, owners, md, live):
    """2026-12-22: five decoders registered under foundation with the vendored-crates tag load the derive string of
    RawSignatureTracker through a relocated &str in .data.rel.ro. Owner rule: derived code with a first-party visitor
    inlined belongs to the type owner, without a dependency tag (README, Dependency tag on derived code)."""
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as fh:
        elf = ELFFile(fh)
        rela = {}
        for sec in elf.iter_sections():
            if sec.name == '.rela.dyn':
                raw = blob[sec['sh_offset']:sec['sh_offset'] + sec['sh_size']]
                for k in range(0, len(raw), 24):
                    off, info, addend = struct.unpack('<QQq', raw[k:k + 24])
                    if info & 0xffffffff == 8:
                        rela[off] = addend
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='\t')}
    want = 'struct %s with 3 elements' % DERIVE_TYPE
    owner = owners[DERIVE_TYPE]['owner'].split(':', 1)[1]
    for start, wid in sorted(DERIVED.items()):
        w = live[wid]
        end = int(str(w['end']), 0)
        hits = []
        for i in md.disasm(rd(start, end - start), start):
            m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', i.op_str)
            if not m:
                continue
            t = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
            if t in rela:
                n = struct.unpack('<Q', rd(t + 8, 8))[0]
                if n == len(want) and rd(rela[t], n) == want.encode():
                    hits.append((i.address, t, rela[t]))
        row = moved[wid]
        print(f'{start:#x} {wid} ({end - start} B): ' + ', '.join(f'{a:#x} -> &str {t:#x} -> {p:#x}' for a, t, p in hits)
              + f' {want!r}; type owner {owner}; moved {row["old_component"]}/{row["old_dependency"]} -> {w["component"]}/'
              f'{w.get("dependency")}')
        assert hits and owner == row['new_component'] == w['component'] and not w.get('dependency') \
            and row['old_component'] == 'foundation' and row['old_dependency'] == 'vendored-crates'
    print('derived decoders', len(DERIVED), 'checked')


if __name__ == '__main__':
    main()
