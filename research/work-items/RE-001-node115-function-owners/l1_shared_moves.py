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
        if not (name == t and owner == row['new_component'] == w['component'] and row['old_component'] == 'l1-shared'):
            raise AssertionError()
    print('all', len(MOVES), 'checked')
    check_derived(blob, segs, rd, owners, md, live)
    check_callers(blob, live)
    check_locations(blob, rd, live)
    check_fields(rd, owners, md, live)
    check_verdicts(live)
    check_instances(rd, live)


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
        if not (hits and owner == row['new_component'] == w['component'] and not w.get('dependency') \
            and row['old_component'] == 'foundation' and row['old_dependency'] == 'vendored-crates'):
            raise AssertionError()
    print('derived decoders', len(DERIVED), 'checked')


CALLER_MOVES = {0x23bd7e0: 'node115-fp-ser2-consensus-23bd7e0', 0x23bda20: 'node115-fp-ser2-consensus-23bda20',
                0x3663f60: 'node115-fp-ser2-consensus-3663f60', 0x534c020: 'node115-fp-ser2-consensus-534c020',
                0x534c140: 'node115-fp-ser2-consensus-534c140'}


def check_callers(blob, live):
    """2026-12-23: BlsRSBytes {R_bytes, s_bytes} serializers l1-shared -> action-wire, agreed with consensus-lead and
    action-wire-lead. Caller evidence only (type file unknown): every direct call or jump into each body comes from a
    Serialize for RegisterValidatorAction window (action-wire) or from a dependency-tagged window."""
    import numpy as np
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as fh:
        tx = ELFFile(fh).get_section_by_name('.text')
        tva, to, size = tx['sh_addr'], tx['sh_offset'], tx['sh_size']
    tb = np.frombuffer(blob[to:to + size], dtype=np.uint8).astype(np.int64)
    n = len(tb) - 5
    d = tb[1:n + 1] | (tb[2:n + 2] << 8) | (tb[3:n + 3] << 16) | (tb[4:n + 4] << 24)
    d = np.where(d >= 2 ** 31, d - 2 ** 32, d)
    dest = tva + np.arange(n, dtype=np.int64) + 5 + d
    op = tb[:n]
    windows = sorted((int(str(w['start']), 0), int(str(w['end']), 0), w) for w in live.values() if w.get('target') == 'node115')
    import bisect
    starts = [x[0] for x in windows]
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='\t')}
    for start, wid in sorted(CALLER_MOVES.items()):
        sites = [tva + int(i) for i in np.nonzero(((op == 0xe8) | (op == 0xe9)) & (dest == start))[0]]
        callers = []
        for va in sites:
            i = bisect.bisect_right(starts, va) - 1
            w = windows[i][2] if i >= 0 and windows[i][0] <= va < windows[i][1] else None
            callers.append((va, w))
        w = live[wid]
        row = moved[wid]
        print(f'{start:#x} {wid}: callers ' + ', '.join(f'{va:#x} in {c["id"] if c else "unregistered"} '
              f'({c["component"] + "/" + str(c.get("dependency")) if c else "-"})' for va, c in callers)
              + f'; moved {row["old_component"]} -> {row["new_component"]}; registry now {w["component"]}')
        if not (callers and all(c and (c.get('dependency') or (c['component'] == 'action-wire'
                                                               and 'RegisterValidatorAction' in c.get('label', '')))
                               for _, c in callers)):
            raise AssertionError()
        if not (any(c['component'] == 'action-wire' and not c.get('dependency') for _, c in callers) or start in (0x23bda20, 0x534c020)):
            raise AssertionError()
        if not (row['old_component'] == 'l1-shared' and row['new_component'] == w['component'] == 'action-wire'):
            raise AssertionError()
    print('caller moves', len(CALLER_MOVES), 'checked')


LOCATION_MOVES = {0x5afa7f0: 'node115-signature-tracker-5afa7f0', 0x5afadd0: 'node115-signature-tracker-5afadd0'}
LOCATION_FILE = 'l1/src/abci/hash_signature_tracker.rs'


def check_locations(blob, rd, live):
    """2026-12-23: two hash-signature-tracker add twins l1-shared -> abci. Every panic Location the body addresses names
    l1/src/abci/hash_signature_tracker.rs, and every other function the owner table ties to that file is an abci window."""
    import gzip
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as fh:
        rel = {r['r_offset']: r['r_addend'] for r in ELFFile(fh).get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='	')}
    for start, wid in sorted(LOCATION_MOVES.items()):
        w = live[wid]
        files = []
        for ins in md.disasm(rd(start, w['end'] - start), start):
            m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', ins.op_str)
            if ins.mnemonic != 'lea' or not m:
                continue
            t = ins.address + ins.size + (1 if m[1] == '+' else -1) * int(m[2], 16)
            if t in rel and t + 8 not in rel:
                n, line, col = struct.unpack('<QII', rd(t + 8, 16))
                text = rd(rel[t], n) if 0 < n < 200 else b''
                if text.endswith(b'.rs'):
                    files.append((t, text.decode(), line, col))
        row = moved[wid]
        print(f'{start:#x} {wid}: Locations ' + ', '.join(f'{t:#x} {f}:{l}:{c}' for t, f, l, c in files)
              + f'; moved {row["old_component"]} -> {row["new_component"]}; registry now {w["component"]}')
        own = [f for _, f, _, _ in files if not f.startswith('/rustc/')]
        if not (own and all(f == LOCATION_FILE for f in own)):
            raise AssertionError()
        if not (row['old_component'] == 'l1-shared' and row['new_component'] == w['component'] == 'abci'):
            raise AssertionError()
    with gzip.open(HERE / 'owners.tsv.gz', 'rt') as fh:
        same = [r for r in fh.read().splitlines() if LOCATION_FILE in r]
    starts = {int(r.split('	')[0], 16) for r in same}
    by_start = {int(str(w['start']), 0): w for w in live.values() if w.get('target') == 'node115'}
    others = sorted(s for s in starts if s not in LOCATION_MOVES)
    print('other functions naming ' + LOCATION_FILE + ': ' + ', '.join(
        f'{s:#x} {by_start[s]["component"] if s in by_start else "unregistered"}' for s in others))
    if not (others and all(s not in by_start or by_start[s]['component'] == 'abci' for s in others)):
        raise AssertionError()
    print('location moves', len(LOCATION_MOVES), 'checked')


FIELD_MOVES = {0x2d22660: 'node115-fp-ser3-l1-shared-2d22660', 0x58de770: 'node115-fp-ser3-l1-shared-58de770'}
FIELD_TYPE = 'ReserveAccumulator'
FIELD_KEYS = ['spot', 'order_ntl', 'max_px', 'ema']


def check_fields(rd, owners, md, live):
    """2026-12-23: two serde_json struct-map serializers l1-shared -> exchange (they were labelled SpotHyperliquidityRange,
    a name that is not in the binary). Each body passes exactly the four field keys of ReserveAccumulator, in declaration
    order, to the serialize_field helpers (lea rsi to the key, mov edx with its length). Both callers are generic serde_json
    collect_seq instances, so the type is the evidence; type-owners.tsv gives ReserveAccumulator to exchange (reviewed)."""
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='	')}
    t = owners[FIELD_TYPE]
    print(f'type-owners {FIELD_TYPE}: {t["owner"]} ({t["basis"]})')
    if not (t['owner'] == 'component:exchange' and t['basis'] == 'reviewed'):
        raise AssertionError()
    for start, wid in sorted(FIELD_MOVES.items()):
        w = live[wid]
        insns = list(md.disasm(rd(start, w['end'] - start), start))
        keys = []
        for i, ins in enumerate(insns):
            m = re.search(r'^rsi, \[rip ([+-]) (0x[0-9a-f]+)\]$', ins.op_str)
            if ins.mnemonic != 'lea' or not m:
                continue
            target = ins.address + ins.size + int(m[2], 16) * (1 if m[1] == '+' else -1)
            mov = next((j for j in insns[i + 1:i + 4] if j.mnemonic == 'mov' and j.op_str.startswith('edx, ')), None)
            if mov is not None:
                keys.append(rd(target, int(mov.op_str.split(', ')[1], 0)).decode())
        row = moved[wid]
        print(f'{start:#x} {wid}: keys {keys}; moved {row["old_component"]} -> {row["new_component"]}; registry now '
              f'{w["component"]}; label {w["label"]!r}')
        if not (keys == FIELD_KEYS):
            raise AssertionError()
        if not (row['old_component'] == 'l1-shared' and row['new_component'] == w['component'] == 'exchange'):
            raise AssertionError()
        if not (FIELD_TYPE in w['label'] and 'Hyperliquidity' not in w['label']):
            raise AssertionError()
    print('field moves', len(FIELD_MOVES), 'checked')


VERDICT_MOVES = {0x2a8ccc0: 'node115-due-users-collect-2a8ccc0',
                 0x1543ce0: 'node115-fp-w4-1543ce0',
                 0x1553730: 'node115-fp-w4-1553730',
                 0x24c0ee0: 'node115-i3917-bridge-retain-24c0ee0',
                 0x24c1690: 'node115-i3917-bridge-retain-24c1690',
                 0x24c3a60: 'node115-i3917-bridge-retain-24c3a60',
                 0x2891910: 'node115-fp-dbg-w2-l1-shared-2891910',
                 0x28919d0: 'node115-fp-dbg-w2-l1-shared-28919d0',
                 0x2891a80: 'node115-fp-dbg-w2-l1-shared-2891a80',
                 0x2fbdc10: 'node115-serde-fields-2fbdc10',
                 0x469a0e0: 'node115-fp-dbg-w2-l1-shared-469a0e0',
                 0x469a190: 'node115-fp-dbg-w2-l1-shared-469a190',
                 0x469a280: 'node115-fp-dbg-w2-l1-shared-469a280',
                 0x50ba870: 'node115-fp-dbg-w2-l1-shared-50ba870',
                 0x50ba930: 'node115-fp-dbg-w2-l1-shared-50ba930',
                 0x57c3c90: 'node115-fp-w4-57c3c90',
                 0x57f0120: 'node115-i3917-bridge-retain-57f0120',
                 0x57f14a0: 'node115-i3917-bridge-retain-57f14a0',
                 0x57f1690: 'node115-i3917-bridge-retain-57f1690'}
RESIDUAL = ROOT / 'research/work-items/RE-001-i3914-l1-shared-residual-ownership'


def check_verdicts(live):
    """2026-12-24: windows that the residual-ownership verdicts give to another component. The anchors themselves are
    rechecked against the binary by that packet's verify.py; here the registry must agree with the verdict. 0x2a8ccc0
    (the parallel collect of users the agent sweep keeps) is called from the exchange block start and its filter
    closure queries clearinghouse and spot balances (seventh pass, grade callee-location). The other 18 are used only by
    code of the new owner (eighth pass, 2026-12-25, grade callers-owned)."""
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='	')}
    with (RESIDUAL / 'verdicts.tsv').open() as fh:
        verdicts = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='	')}
    for start, wid in sorted(VERDICT_MOVES.items()):
        w, v, row = live[wid], verdicts[start], moved[wid]
        print(f'{start:#x} {wid}: verdict {v["owner"]} ({v["grade"]}: {v["anchors"]}); moved {row["old_component"]} -> '
              f'{row["new_component"]}; registry now {w["component"]}')
        if not (w['start'] == start and w['end'] == int(v['end_va'], 16)):
            raise AssertionError()
        if not (row['old_component'] == 'l1-shared' and row['new_component'] == w['component'] == v['owner']):
            raise AssertionError()
    print('verdict moves', len(VERDICT_MOVES), 'checked')


INSTANCE_MOVES = {0x368c5b0: 'node115-i3917-bridge-withdrawal-final-votes-368c5b0'}
INSTANCE_SIBLINGS = ['node115-i3914-l1-shared-tracker-add-368eeb0', 'node115-i3914-l1-shared-tracker-add-368fa30',
                     'node115-i3917-signature-trackers-368acd0', 'node115-i3917-signature-trackers-368b9d0',
                     'node115-i3917-signature-trackers-368e2e0']
TRACKER_LOCATION = ('l1/src/raw_signature_tracker.rs', 231)


def check_instances(rd, live):
    """2026-12-24: instances of the generic RawSignatureTracker add step go to l1-shared like their siblings. The owner
    table proves each one by its own Location (raw_signature_tracker.rs:231); the five registered siblings (Raw signature tracker add) are l1-shared and proved there."""
    import gzip
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {r['window_id']: r for r in csv.DictReader(fh, delimiter='	')}
    with gzip.open(HERE.parent / 'RE-001-node115-function-owners/owners.tsv.gz', 'rt') as fh:
        owners = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='	')}
    loc = '%s:%d' % TRACKER_LOCATION
    for wid in INSTANCE_SIBLINGS:
        w = live[wid]
        o = owners[w['start']]
        if not (w['component'] == 'l1-shared' and o['owner'] == 'component:l1-shared' and o['class'] == 'proved'):
            raise AssertionError(wid)
        if not ('tracker add' in w['label']):
            raise AssertionError(wid)
    for start, wid in sorted(INSTANCE_MOVES.items()):
        w, o, row = live[wid], owners[start], moved[wid]
        print(f'{start:#x} {wid}: owner table {o["owner"]} {o["class"]} ({o["rule"]}: {o["evidence"]}); moved '
              f'{row["old_component"]} -> {row["new_component"]}; registry now {w["component"]}')
        if not (o['owner'] == 'component:l1-shared' and o['class'] == 'proved' and o['evidence'] == loc):
            raise AssertionError()
        if not (w['end'] - w['start'] == int(o['size']) and row['new_component'] == w['component'] == 'l1-shared'):
            raise AssertionError()
    print('instance moves', len(INSTANCE_MOVES), 'checked; siblings', len(INSTANCE_SIBLINGS), 'l1-shared')


if __name__ == '__main__':
    main()
