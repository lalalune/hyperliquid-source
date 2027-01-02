#!/usr/bin/env python3
"""Independent relocation placement for 69 node #115 first-party bridge windows (13,074 B).

Zero native-displacement reading for target prediction:
- 54 Visitor::expecting windows: unique singleton .rodata string match (excluding ' with ').
- 13 Wave-4 Bridge2/EthEventId FieldVisitor windows: blind instruction-boundary .rodata
  jump-table search + unique 16-byte-aligned .rodata.cst16 (< 0x458000) constant match.
- 2 Display::fmt windows (BridgeRole 0x457cf20, BridgeEventVariant 0x44e5f40): unique
  .rodata literal/contiguous-block match + blind 6-cell jump-table search + GOT slot
  0x64df720 independently verified from external non-bridge Display::fmt witnesses.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = 'research/work-items/RE-001-i3917-bridge-relocations-raw-equal'
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))

import capstone
from byte_progress import compare, load_coverage, load_registry
from elf_index import sections
import sys as _sys
_sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[3] / "research/work-items/RE-001-node115-function-owners"))
from moved import restore as _restore  # owners as when this packet was built; later moves are in moved-windows.tsv

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DELTA_PATH = ROOT / 'work/i3917/delta-batch2-bridge-relocations-raw-equal.json'

# Independent non-bridge Display::fmt witnesses that jump through GOT slot 0x64df720
# (core::fmt::Formatter::write_str).
WRITE_STR_WITNESSES = [
    {'id': 'node115-fp-dbg-w2-node-runtime-5aab090', 'start': 0x5aab090, 'end': 0x5aab0c2},
    {'id': 'node115-fp-dbg-w2-node-runtime-5b56320', 'start': 0x5b56320, 'end': 0x5b56384},
]

# 18 exact Visitor::expecting diagnostic labels (all unique .rodata singletons excluding ' with ').
VISITOR_LABELS = {
    'struct Bridge2': b'struct Bridge2',
    'struct BridgeValidatorSet': b'struct BridgeValidatorSet',
    'struct EthEventId': b'struct EthEventId',
    'struct PendingWithdrawals': b'struct PendingWithdrawals',
    'struct TotalWithdrawal': b'struct TotalWithdrawal',
    'struct VoteEthDepositAction': b'struct VoteEthDepositAction',
    'struct VoteEthFinalizedValidatorSetUpdateAction': b'struct VoteEthFinalizedValidatorSetUpdateAction',
    'struct VoteEthFinalizedWithdrawalAction': b'struct VoteEthFinalizedWithdrawalAction',
    'tuple struct BridgeEpoch': b'tuple struct BridgeEpoch',
    'tuple struct BridgeValidator': b'tuple struct BridgeValidator',
    'tuple struct DestinationChainId': b'tuple struct DestinationChainId',
    'enum EventType': b'enum EventType',
    'struct FinishedDeposit': b'struct FinishedDeposit',
    'struct L1ValidatorVoteBridgeDepositAction': b'struct L1ValidatorVoteBridgeDepositAction',
    'struct DestinationAndUsd': b'struct DestinationAndUsd',
    'struct UserAndUsd': b'struct UserAndUsd',
    'struct DepositVoteStats': b'struct DepositVoteStats',
    'struct ValidatorSignWithdrawalAction': b'struct ValidatorSignWithdrawalAction',
}

# Ordered 16-byte SIMD chunks loaded by Bridge2::FieldVisitor::visit_str (offsets 63..596).
BRIDGE2_VISIT_STR_CST16 = [
    (63, b'sit_block_number'),
    (71, b'last_pruned_depo'),
    (117, b'ed_deposits_data'),
    (125, b'finished_deposit'),
    (171, b'to_deposit_votes'),
    (179, b'eth_id_to_deposi'),
    (225, b'rawal_signatures'),
    (233, b'withdrawal_signa'),
    (434, b'gnatures\x00\x00\x00\x00\x00\x00\x00\x00'),
    (442, b'validator_set_si'),
    (488, b'_finalized_votes'),
    (496, b'withdrawal_final'),
    (538, b'_finalized_votes'),
    (546, b'validator_set_fi'),
    (588, b'thdrawal_to_time'),
    (596, b'finished_withdra'),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_unique_visitor_label(ro_bytes: bytes, ro_va: int, needle: bytes) -> int:
    hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        after = ro_bytes[idx + len(needle):idx + len(needle) + 6]
        if not after.startswith(b' with '):
            hits.append(ro_va + idx)
        pos = idx + 1
    if len(hits) != 1:
        raise ValueError(f'Expected 1 .rodata hit for {needle!r}, got {len(hits)}: {hits}')
    return hits[0]


def find_unique_cst16(ro_bytes: bytes, ro_va: int, chunk16: bytes) -> int:
    if not (len(chunk16) == 16):
        raise AssertionError()
    hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk16, pos)
        if idx == -1:
            break
        va = ro_va + idx
        if va % 16 == 0 and 0x44f000 <= va < 0x458000:
            hits.append(va)
        pos = idx + 1
    if len(hits) != 1:
        raise ValueError(f'Expected 1 .rodata.cst16 hit for {chunk16!r}, got {len(hits)}: {hits}')
    return hits[0]


def find_unique_jt(ro_bytes: bytes, ro_va: int, s: int, valid_offs: set[int], ncells: int, sub_spec=None) -> int:
    """Blind .rodata scan for a PC-relative i32 jump table whose cells all land on valid_offs."""
    hits = []
    total_bytes = 4 * ncells
    if sub_spec is not None:
        sub_delta, sub_cells = sub_spec
        total_bytes = max(total_bytes, sub_delta + 4 * sub_cells)
    n = len(ro_bytes)
    for off in range(0, n - total_bytes + 1, 4):
        va = ro_va + off
        ok = True
        for k in range(ncells):
            ck = struct.unpack_from('<i', ro_bytes, off + 4 * k)[0]
            if (va + ck) - s not in valid_offs:
                ok = False
                break
        if not ok:
            continue
        if sub_spec is not None:
            sub_delta, sub_cells = sub_spec
            sub_va = va + sub_delta
            for k in range(sub_cells):
                ck = struct.unpack_from('<i', ro_bytes, off + sub_delta + 4 * k)[0]
                if (sub_va + ck) - s not in valid_offs:
                    ok = False
                    break
            if not ok:
                continue
        hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected 1 jump table for {hex(s)} (ncells={ncells}), got {len(hits)}: {[hex(x) for x in hits]}')
    return hits[0]


def verify_write_str_got_slot(target_bytes: bytes, ttext: dict) -> int:
    """Independently recover Formatter::write_str GOT slot from non-bridge Display::fmt witnesses."""
    slots_per_witness = []
    for wit in WRITE_STR_WITNESSES:
        s, e = wit['start'], wit['end']
        tb = target_bytes[ttext['offset'] + s - ttext['address']:ttext['offset'] + e - ttext['address']]
        found = set()
        for i in range(len(tb) - 6):
            if tb[i] == 0xff and tb[i + 1] in (0x15, 0x25):
                disp = struct.unpack_from('<i', tb, i + 2)[0]
                found.add(s + i + 6 + disp)
        slots_per_witness.append(found)
    shared = set.intersection(*slots_per_witness)
    if len(shared) != 1:
        raise ValueError(f'Expected 1 shared GOT slot across write_str witnesses, got {shared}')
    return next(iter(shared))


def extract_label_from_window(w: dict) -> str | None:
    lbl = w.get('label', '')
    for name in VISITOR_LABELS:
        if f'({name})' in lbl:
            return name
    return None


def resolve_relocs_for_window(w: dict, ev_cache: dict):
    rref = w['relocations']
    if rref is None:
        return []
    p = rref['path']
    if p not in ev_cache:
        ev_cache[p] = json.loads((ROOT / p).read_text())
    val = ev_cache[p]
    for k in rref['pointer']:
        val = val[k]
    return val


def build_or_check(check_only: bool = False):
    target_bytes = (ROOT / TARGET_REL).read_bytes()
    if sha256_bytes(target_bytes) != TARGET_SHA:
        raise ValueError('Target ELF SHA-256 mismatch')
    secs = {s['name']: s for s in sections(target_bytes)}
    ttext = secs['.text']
    tro = secs['.rodata']
    ro_bytes = target_bytes[tro['offset']:tro['offset'] + tro['size']]
    ro_va = tro['address']

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    write_str_got = verify_write_str_got_slot(target_bytes, ttext)

    # Pre-resolve unique .rodata addresses independently
    visitor_va = {name: find_unique_visitor_label(ro_bytes, ro_va, raw) for name, raw in VISITOR_LABELS.items()}
    cst16_va = {raw: find_unique_cst16(ro_bytes, ro_va, raw) for _, raw in BRIDGE2_VISIT_STR_CST16}

    # BridgeRole::fmt literals: "LockerFinalizer" singleton
    lf_hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(b'LockerFinalizer', pos)
        if idx == -1:
            break
        lf_hits.append(ro_va + idx)
        pos = idx + 1
    if not (len(lf_hits) == 1):
        raise AssertionError()
    locker_va = lf_hits[0]
    finalizer_va = locker_va + 6

    # BridgeEventVariant::fmt literals:
    # 1) "RequestedValidatorSetUpdate" unique singleton in .rodata
    rvsu_hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(b'RequestedValidatorSetUpdate', pos)
        if idx == -1:
            break
        rvsu_hits.append(ro_va + idx)
        pos = idx + 1
    if not (len(rvsu_hits) == 1):
        raise AssertionError()
    req_valset_va = rvsu_hits[0]

    # 2) Contiguous 5-variant block in the same CGU as the function's jump table
    block5 = b'DepositInvalidatedWithdrawalRequestedWithdrawalFinalizedWithdrawalFinalizedValidatorSetUpdate'
    block5_hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(block5, pos)
        if idx == -1:
            break
        block5_hits.append(ro_va + idx)
        pos = idx + 1
    if not (len(block5_hits) == 3):
        raise AssertionError()

    # Load registry (from previous.json when checking if already upgraded, else research/byte-windows.json)
    bw = load_registry(ROOT)
    bw = {**bw, "windows": _restore(bw["windows"])}
    ev_cache = {}

    selected = []
    packet_ids = {r['id'] for r in json.loads((ROOT / PACKET_REL / 'comparison.json').read_text())['records']}
    for w in bw['windows']:
        if w.get('component') != 'bridge' or 'dependency' in w:
            continue
        wid = w['id']
        if wid not in packet_ids:
            continue
        # A later packet rebuilt the text of the placeholder harness and keeps the row it replaced
        while w.get('evidence') == 'research/work-items/RE-001-node115-operand-content-audit/comparison.json':
            w = w['prior_candidate']
        # If already upgraded by us, use prior_candidate as base
        base = w['prior_candidate'] if w.get('evidence') == f'{PACKET_REL}/comparison.json' else w
        if base['end'] - base['start'] == 25 and extract_label_from_window(base) is not None:
            selected.append(('visitor_expecting', base))
        elif 'first-party-wave4-consolidation' in base.get('evidence', ''):
            selected.append(('wave4_field_visitor', base))
        elif wid in ('node115-fp-w8-bridge-457cf20', 'node115-fp-w9-bridge-44e5f40'):
            selected.append(('display_fmt', base))

    selected.sort(key=lambda pair: (pair[1]['start'], pair[1]['id']))
    if not (len(selected) == 69):
        raise AssertionError(f'Expected 69 bridge windows, got {len(selected)}')

    placed_buf = bytearray()
    records = []
    previous_entries = []
    delta_windows = []
    total_shift_controls = 0
    total_jt_shift_controls = 0

    for idx, (category, base) in enumerate(selected):
        wid = base['id']
        s, e = base['start'], base['end']
        sz = e - s
        toff = ttext['offset'] + s - ttext['address']
        tbody = target_bytes[toff:toff + sz]
        if not (sha256_bytes(tbody) == base['target_body_sha256']):
            raise AssertionError()

        src_bytes_all = (ROOT / base['source']['path']).read_bytes()
        src_off = base['source'].get('offset', 0)
        unlinked = src_bytes_all[src_off:src_off + sz]
        if not (sha256_bytes(unlinked) == base['source']['body_sha256']):
            raise AssertionError()

        rels = resolve_relocs_for_window(base, ev_cache)
        valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}

        fields = []
        if category == 'visitor_expecting':
            lbl = extract_label_from_window(base)
            if not (len(rels) == 1 and rels[0]['offset'] == 14 and rels[0]['kind'] == 2):
                raise AssertionError()
            dest = visitor_va[lbl]
            fields.append({
                'offset': rels[0]['offset'],
                'width': 4,
                'kind': rels[0]['kind'],
                'addend': rels[0]['addend'],
                'destination': dest,
                'basis': f'unique_rodata_singleton:{lbl}',
            })
        elif category == 'wave4_field_visitor':
            if sz == 2307:
                # Bridge2::FieldVisitor::visit_bytes: 32-cell primary table + 15-cell secondary at +0x80
                jt = find_unique_jt(ro_bytes, ro_va, s, valid_offs, 32)
                if not (len(rels) == 2 and rels[0]['offset'] == 19 and rels[1]['offset'] == 1120):
                    raise AssertionError()
                for r in rels:
                    fields.append({
                        'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend'],
                        'destination': jt, 'basis': 'blind_rodata_jt:32_cells',
                    })
            elif sz == 251:
                # EthEventId::FieldVisitor::visit_str: 12-cell primary + 19-cell secondary at +48
                jt = find_unique_jt(ro_bytes, ro_va, s, valid_offs, 12, sub_spec=(48, 19))
                if not (len(rels) == 2 and rels[0]['offset'] == 19 and rels[1]['offset'] == 50):
                    raise AssertionError()
                for r in rels:
                    fields.append({
                        'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend'],
                        'destination': jt, 'basis': 'blind_rodata_jt:12+19_cells',
                    })
            elif sz == 670:
                # Bridge2::FieldVisitor::visit_str: 32-cell jump table + 16 .rodata.cst16 chunks
                jt = find_unique_jt(ro_bytes, ro_va, s, valid_offs, 32)
                if not (len(rels) == 17 and rels[0]['offset'] == 19):
                    raise AssertionError()
                fields.append({
                    'offset': rels[0]['offset'], 'width': 4, 'kind': rels[0]['kind'], 'addend': rels[0]['addend'],
                    'destination': jt, 'basis': 'blind_rodata_jt:32_cells',
                })
                chunk_by_off = dict(BRIDGE2_VISIT_STR_CST16)
                for r in rels[1:]:
                    ch = chunk_by_off[r['offset']]
                    fields.append({
                        'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend'],
                        'destination': cst16_va[ch], 'basis': f'unique_cst16:{ch.decode("latin1")}',
                    })
            else:
                raise ValueError(f'Unexpected wave4 size {sz}')
        elif category == 'display_fmt':
            if wid == 'node115-fp-w8-bridge-457cf20':
                # BridgeRole::fmt: Finalizer at off 11, write_str GOT at 25, Locker at 32, write_str GOT at 46
                mapping = {
                    11: (finalizer_va, 'unique_rodata_singleton:Finalizer'),
                    25: (write_str_got, 'witness_got:Formatter::write_str'),
                    32: (locker_va, 'unique_rodata_singleton:LockerFinalizer'),
                    46: (write_str_got, 'witness_got:Formatter::write_str'),
                }
                for r in rels:
                    dest, basis = mapping[r['offset']]
                    fields.append({
                        'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend'],
                        'destination': dest, 'basis': basis,
                    })
            elif wid == 'node115-fp-w9-bridge-44e5f40':
                # BridgeEventVariant::fmt: 6-cell jump table + 5-variant block nearest JT + RequestedValidatorSetUpdate + 6 GOT write_str
                jt = find_unique_jt(ro_bytes, ro_va, s, valid_offs, 6)
                b5 = min(block5_hits, key=lambda va: abs(va - jt))
                mapping = {
                    9: (jt, 'blind_rodata_jt:6_cells'),
                    25: (b5 + 0, 'cgu_rodata_block5:Deposit'),
                    39: (write_str_got, 'witness_got:Formatter::write_str'),
                    46: (b5 + 66, 'cgu_rodata_block5:FinalizedValidatorSetUpdate'),
                    60: (write_str_got, 'witness_got:Formatter::write_str'),
                    67: (b5 + 28, 'cgu_rodata_block5:RequestedWithdrawal'),
                    81: (write_str_got, 'witness_got:Formatter::write_str'),
                    88: (b5 + 47, 'cgu_rodata_block5:FinalizedWithdrawal'),
                    102: (write_str_got, 'witness_got:Formatter::write_str'),
                    109: (b5 + 7, 'cgu_rodata_block5:InvalidatedWithdrawal'),
                    123: (write_str_got, 'witness_got:Formatter::write_str'),
                    130: (req_valset_va, 'unique_rodata_singleton:RequestedValidatorSetUpdate'),
                    144: (write_str_got, 'witness_got:Formatter::write_str'),
                }
                for r in rels:
                    dest, basis = mapping[r['offset']]
                    fields.append({
                        'offset': r['offset'], 'width': 4, 'kind': r['kind'], 'addend': r['addend'],
                        'destination': dest, 'basis': basis,
                    })
            else:
                raise ValueError(f'Unexpected display_fmt {wid}')

        # Apply placements: ELF PC-relative formula = (S + A) - P = destination + addend - (start + offset)
        placed = bytearray(unlinked)
        orig_slots = []
        for f in fields:
            off = f['offset']
            orig_slots.append((off, bytes(placed[off:off + 4])))
            disp = f['destination'] + f['addend'] - (s + off)
            struct.pack_into('<i', placed, off, disp)

        # Must be 100% raw-equal to node #115 target bytes with ZERO relocations!
        cmp_before = compare(unlinked, tbody, rels)
        cmp_after = compare(bytes(placed), tbody, [])
        if not cmp_after['raw_equal']:
            raise ValueError(f'Placement failed raw_equal for {wid}: diffs={cmp_after["raw_difference_offsets"][:10]}')

        # Reversibility control: restoring original 4-byte field values recovers exact unlinked bytes!
        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off:off + 4] = orig4
        if not (bytes(reverted) == unlinked):
            raise AssertionError(f'Reversibility failed for {wid}')

        # Negative control 1: +8 shift on EVERY placed field must fail raw_equal!
        for f in fields:
            off = f['offset']
            bad = bytearray(placed)
            bad_disp = (f['destination'] + 8) + f['addend'] - (s + off)
            struct.pack_into('<i', bad, off, bad_disp)
            if not (bytes(bad) != tbody):
                raise AssertionError(f'+8 shift unexpectedly matched for {wid} off={off}')
            total_shift_controls += 1
            if f['basis'].startswith('blind_rodata_jt:'):
                bad4 = bytearray(placed)
                bad4_disp = (f['destination'] + 4) + f['addend'] - (s + off)
                struct.pack_into('<i', bad4, off, bad4_disp)
                if not (bytes(bad4) != tbody):
                    raise AssertionError(f'+4 JT shift unexpectedly matched for {wid}')
                total_jt_shift_controls += 1

        # Negative control 2: 1-bit flip on placed body must fail raw_equal!
        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        if not (bytes(flipped) != tbody):
            raise AssertionError()

        poff = len(placed_buf)
        placed_buf.extend(placed)
        psha = sha256_bytes(bytes(placed))

        records.append({
            'id': wid,
            'category': category,
            'component': 'bridge',
            'start_va': hex(s),
            'end_va': hex(e),
            'start': s,
            'end': e,
            'size': sz,
            'placed_offset': poff,
            'target_body_sha256': base['target_body_sha256'],
            'unlinked_body_sha256': base['source']['body_sha256'],
            'placed_body_sha256': psha,
            'raw_equal_before': cmp_before['raw_equal_bytes'],
            'raw_equal_after': cmp_after['raw_equal_bytes'],
            'fields': fields,
            'relocations': [],
        })
        previous_entries.append(base)
        delta_windows.append({
            'id': wid,
            'label': base['label'],
            'component': 'bridge',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': base['target_body_sha256'],
            'source': {
                'path': f'{PACKET_REL}/placed.bin',
                'encoding': 'binary',
                'offset': poff,
                'body_sha256': psha,
            },
            'source_kind': base['source_kind'],
            'boundary_basis': base['boundary_basis'] + ' (independently linked to 100% raw-equal)',
            'evidence': f'{PACKET_REL}/comparison.json',
            'relocations': None,
            'prior_candidate': base,
        })

    summary = {
        'windows': len(records),
        'total_bytes': sum(r['size'] for r in records),
        'raw_equal_windows_before': 0,
        'raw_equal_windows_after': len(records),
        'raw_equal_bytes_before': sum(r['raw_equal_before'] for r in records),
        'raw_equal_bytes_after': sum(r['raw_equal_after'] for r in records),
        'raw_equal_bytes_gain': sum(r['raw_equal_after'] - r['raw_equal_before'] for r in records),
        'relocations_placed': sum(len(r['fields']) for r in records),
        'relocations_remaining': 0,
        'shift8_controls_failed': total_shift_controls,
        'jt_shift4_controls_failed': total_jt_shift_controls,
        'bitflip_controls_failed': len(records),
        'reversibility_verified': len(records),
        'placed_bin_sha256': sha256_bytes(bytes(placed_buf)),
        'by_category': {
            cat: {
                'windows': sum(1 for r in records if r['category'] == cat),
                'bytes': sum(r['size'] for r in records if r['category'] == cat),
                'relocations_placed': sum(len(r['fields']) for r in records if r['category'] == cat),
            }
            for cat in ('visitor_expecting', 'wave4_field_visitor', 'display_fmt')
        },
    }

    doc = {
        'schema_version': 1,
        'packet': 'RE-001-i3917-bridge-relocations-raw-equal',
        'issue': 3917,
        'component': 'bridge',
        'target': {'path': TARGET_REL, 'sha256': TARGET_SHA},
        'tools': {
            'python': sys.version.split()[0],
            'capstone': capstone.__version__,
        },
        'write_str_got_slot': hex(write_str_got),
        'write_str_witnesses': WRITE_STR_WITNESSES,
        'summary': summary,
        'records': records,
    }

    if check_only:
        if not ((PACKET_DIR / 'placed.bin').read_bytes() == bytes(placed_buf)):
            raise AssertionError('placed.bin drift')
        cur_doc = json.loads((PACKET_DIR / 'comparison.json').read_text())
        if not (cur_doc['summary'] == summary):
            raise AssertionError('comparison.json summary drift')
        if not (len(cur_doc['records']) == len(records)):
            raise AssertionError()
        print(json.dumps({'status': 'CHECK_PASS', 'summary': summary}, indent=2))
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / 'placed.bin').write_bytes(bytes(placed_buf))
    (PACKET_DIR / 'comparison.json').write_text(json.dumps(doc, indent=2) + '\n')
    (PACKET_DIR / 'previous.json').write_text(json.dumps(previous_entries, indent=2) + '\n')

    delta = {
        'schema_version': 1,
        'packet': 'RE-001-i3917-bridge-relocations-raw-equal',
        'issue': 3917,
        'evidence_sha256': {
            f'{PACKET_REL}/placed.bin': sha256_bytes((PACKET_DIR / 'placed.bin').read_bytes()),
            f'{PACKET_REL}/comparison.json': sha256_bytes((PACKET_DIR / 'comparison.json').read_bytes()),
        },
        'windows': delta_windows,
    }
    DELTA_PATH.write_text(json.dumps(delta, indent=2) + '\n')

    # Stage-validate with byte_progress.load_coverage
    merged = load_registry(ROOT)
    merged = {**merged, "windows": _restore(merged["windows"])}
    merged['evidence_sha256'].update(delta['evidence_sha256'])
    by_id = {w['id']: w for w in delta['windows']}
    merged['windows'] = [by_id.get(w['id'], w) for w in merged['windows']]
    staged = ROOT / 'work/i3917/staged-byte-windows-batch2.json'
    staged.write_text(json.dumps(merged))
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    cov = load_coverage(ROOT, 'work/i3917/staged-byte-windows-batch2.json', components)
    staged.unlink()

    print('BATCH 2 SUMMARY:', json.dumps(summary, indent=2))
    print('STAGED BRIDGE COVERAGE:', json.dumps(cov['components']['bridge'], indent=2))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    build_or_check(check_only=args.check)
