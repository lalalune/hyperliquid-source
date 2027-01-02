#!/usr/bin/env python3
"""Independent relocation placement for 50 node #115 first-party bridge Serde windows (22,731 B).

Zero native-displacement reading for target prediction:
- .plt: _Unwind_Resume@plt independently parsed from .rela.plt + .dynsym + .plt.
- .got: String::from_utf8_lossy & __rust_dealloc independently recovered from non-bridge
  orderbook witnesses (0x23bc530, 0x23bca80).
- .text: All 10 CGU-scoped serde::de::Error::{unknown_field, unknown_variant} callees
  independently recovered from non-bridge witnesses in risk, action-wire, constants, orderbook
  and selected purely by caller CGU band (0: <0x3800000, 1: 0x3800000..0x5000000, 2: >=0x5000000).
- .data.rel.ro: All 7 bridge FIELDS/VARIANTS &[&str] tables independently recovered from
  .rela.dyn R_X86_64_RELATIVE addends within each CGU's .data.rel.ro band.
- .rodata: Blind instruction-boundary jump-table scan + unique 16-byte-aligned .rodata.cst16
  (< 0x458000) singleton scan for BridgeEvent SIMD chunks.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = 'research/work-items/RE-001-i3917-bridge-serde-raw-equal'
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))

import capstone
from byte_progress import compare, load_coverage, load_registry as _load_registry
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  (windows moved to other components since this packet was built)


def load_registry(root):
    registry = _load_registry(root)
    return {**registry, 'windows': restore(registry['windows'])}
from elf_index import sections

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DELTA_PATH = ROOT / 'work/i3917/delta-batch3-bridge-serde-raw-equal.json'

# Independent non-bridge witnesses for GOT slots and all 10 unknown_field/unknown_variant helpers.
GOT_WITNESS_ID = 'node115-fp-serde-23bc530'
TEXT_HELPER_WITNESSES = {
    (0, 'rmp', 'field'): 'node115-fp-borrow-lend-field-rmp-2869450',
    (0, 'rmp', 'variant'): 'node115-fp-chain-name-rmp-2690cd0',
    (0, 'json', 'field'): 'node115-fp-w3-field-send-asset-cross-chain-json-23c9bd0',
    (0, 'json', 'variant'): 'node115-fp-chain-name-json-2690d70',
    (1, 'rmp', 'field'): 'node115-fp-borrow-lend-field-rmp-467fba0',
    (1, 'rmp', 'variant'): 'node115-fp-chain-name-rmp-4682610',
    (1, 'json', 'field'): 'node115-fp-w3-field-send-asset-cross-chain-json-4464000',
    (1, 'json', 'variant'): 'node115-fp-chain-name-json-46826b0',
    (2, 'rmp', 'field'): 'node115-fp-borrow-lend-field-rmp-534bf90',
    (2, 'rmp', 'variant'): 'node115-fp-chain-name-rmp-57c3520',
}

# CGU .data.rel.ro address bands in node #115.
CGU_DR_BANDS = {
    0: (0x6420000, 0x6460000),
    1: (0x6480000, 0x64a0000),
    2: (0x64a0000, 0x64d0000),
}

# Exact expected FIELDS/VARIANTS slices per bridge schema family.
SCHEMA_SLICES = {
    'bridge_event': (
        'variant',
        ('Deposit', 'InvalidatedWithdrawal', 'RequestedWithdrawal',
         'FinalizedWithdrawal', 'FinalizedValidatorSetUpdate', 'RequestedValidatorSetUpdateEvent'),
    ),
    'withdrawal_req': ('field', ('user', 'destination', 'usd', 'nonce', 'signature')),
    'deposit_req': ('field', ('user', 'destination', 'nonce', 'usd', 'ethTxHash')),
    'valset_update': ('field', ('validatorsAndSignatures', 'newActiveEpoch', 'nonce')),
    'vote_deposit': ('field', ('user', 'usd', 'ethId')),
    'valset_sig': ('field', ('validatorSet', 'signature')),
    'valset_only': ('field', ('validatorSet',)),
}

# BridgeEvent 16-byte SIMD chunks in order of appearance in both RMP (342B) and JSON (369B) visit_str.
BRIDGE_EVENT_CST16_RMP = [
    (75, b'lidatorSetUpdate'),
    (83, b'FinalizedValidat'),
    (128, b'idatedWithdrawal'),
    (136, b'InvalidatedWithd'),
    (181, b'uestedWithdrawal'),
    (189, b'RequestedWithdra'),
    (221, b'alizedWithdrawal'),
    (229, b'FinalizedWithdra'),
    (270, b'orSetUpdateEvent'),
    (278, b'RequestedValidat'),
]
BRIDGE_EVENT_CST16_JSON = [
    (78, b'lidatorSetUpdate'),
    (86, b'FinalizedValidat'),
    (132, b'idatedWithdrawal'),
    (140, b'InvalidatedWithd'),
    (186, b'uestedWithdrawal'),
    (194, b'RequestedWithdra'),
    (227, b'alizedWithdrawal'),
    (235, b'FinalizedWithdra'),
    (277, b'orSetUpdateEvent'),
    (285, b'RequestedValidat'),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cgu_of(start_va: int) -> int:
    if start_va < 0x3800000:
        return 0
    if start_va < 0x5000000:
        return 1
    return 2


def resolve_unwind_resume_plt(data: bytes, secs: dict) -> int:
    tplt, trelaplt, tdynsym, tdynstr = secs['.plt'], secs['.rela.plt'], secs['.dynsym'], secs['.dynstr']
    dynstr = data[tdynstr['offset']:tdynstr['offset'] + tdynstr['size']]
    plt_bytes = data[tplt['offset']:tplt['offset'] + tplt['size']]
    for off in range(trelaplt['offset'], trelaplt['offset'] + trelaplt['size'], 24):
        r_offset, r_info, _ = struct.unpack_from('<QQq', data, off)
        sym_idx = r_info >> 32
        st_name = struct.unpack_from('<I', data, tdynsym['offset'] + sym_idx * 24)[0]
        end = dynstr.index(b'\x00', st_name)
        if dynstr[st_name:end].decode('ascii', 'replace') == '_Unwind_Resume':
            for po in range(0, len(plt_bytes) - 6):
                if plt_bytes[po] == 0xff and plt_bytes[po + 1] == 0x25:
                    disp = struct.unpack_from('<i', plt_bytes, po + 2)[0]
                    if tplt['address'] + po + 6 + disp == r_offset:
                        return tplt['address'] + po
    raise ValueError('Could not locate _Unwind_Resume@plt')


def find_unique_cst16(ro_bytes: bytes, ro_va: int, chunk16: bytes) -> int:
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
        raise ValueError(f'Expected 1 .rodata.cst16 hit for {chunk16!r}, got {hits}')
    return hits[0]


def find_unique_jt(ro_bytes: bytes, ro_va: int, s: int, valid_offs: set[int], ncells: int) -> int:
    hits = []
    n = len(ro_bytes)
    for off in range(0, n - 4 * ncells + 1, 4):
        va = ro_va + off
        ok = True
        for k in range(ncells):
            ck = struct.unpack_from('<i', ro_bytes, off + 4 * k)[0]
            if (va + ck) - s not in valid_offs:
                ok = False
                break
        if ok:
            hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected 1 jump table for {hex(s)} (ncells={ncells}), got {[hex(x) for x in hits]}')
    return hits[0]


def find_unique_slice_table_in_cgu(data: bytes, tro: dict, tdr: dict, rel_map: dict, cgu: int, expected: tuple[str, ...]) -> int:
    lo, hi = CGU_DR_BANDS[cgu]
    n_exp = len(expected)
    hits = []
    for va in range(lo, hi, 8):
        ok = True
        for k, s_exp in enumerate(expected):
            p = rel_map.get(va + 16 * k)
            if p is None or not (tro['address'] <= p < tro['address'] + tro['size']):
                ok = False
                break
            l = struct.unpack_from('<Q', data, tdr['offset'] + (va + 16 * k + 8) - tdr['address'])[0]
            if l != len(s_exp):
                ok = False
                break
            ro_off = tro['offset'] + p - tro['address']
            if data[ro_off:ro_off + l] != s_exp.encode('ascii'):
                ok = False
                break
        if not ok:
            continue
        # For 1-element ('validatorSet',), exclude the first element of ('validatorSet', 'signature')
        if n_exp == 1:
            p_next = rel_map.get(va + 16)
            if p_next is not None and tro['address'] <= p_next < tro['address'] + tro['size']:
                l_next = struct.unpack_from('<Q', data, tdr['offset'] + (va + 24) - tdr['address'])[0]
                if l_next == 9 and data[tro['offset'] + p_next - tro['address']:tro['offset'] + p_next - tro['address'] + 9] == b'signature':
                    continue
        hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected 1 .data.rel.ro slice table in CGU {cgu} for {expected}, got {[hex(x) for x in hits]}')
    return hits[0]


def resolve_rels(w: dict, ev_cache: dict):
    chain = [w]
    while chain[-1].get('prior_candidate'):
        chain.append(chain[-1]['prior_candidate'])
    w = next((c for c in reversed(chain) if c.get('relocations') is not None), w)
    rref = w['relocations']
    if rref is None:
        return []
    p = rref['path']
    if p not in ev_cache:
        ev_cache[p] = json.loads((ROOT / p).read_text())
    v = ev_cache[p]
    for k in rref['pointer']:
        v = v[k]
    return v


def classify_window(base: dict, sbody: bytes):
    """Classify a bridge Serde window purely from its ID/label and compiler bytes (zero native peeking)."""
    wid = base['id']
    sz = base['end'] - base['start']
    if wid.startswith('node115-fp-bridge-event-rmp-'):
        return ('rmp', 'bridge_event', 'visit_str', 15, BRIDGE_EVENT_CST16_RMP)
    if wid.startswith('node115-fp-bridge-event-json-'):
        return ('json', 'bridge_event', 'visit_str', 15, BRIDGE_EVENT_CST16_JSON)
    if wid.startswith('node115-fp-w3-field-bridge-withdrawal-req-rmp-'):
        return ('rmp', 'withdrawal_req', 'visit_str', 8, None)
    if wid.startswith('node115-fp-w3-field-bridge-withdrawal-req-json-'):
        return ('json', 'withdrawal_req', 'visit_str', 8, None)
    if wid.startswith('node115-fp-w3-field-bridge-deposit-req-rmp-'):
        return ('rmp', 'deposit_req', 'visit_str', 8, None)
    if wid.startswith('node115-fp-w3-field-bridge-deposit-req-json-'):
        return ('json', 'deposit_req', 'visit_str', 8, None)
    # visit_bytes windows (serde-thinlto, serde-wave2 = RMP, serde-wave3 = JSON)
    fmt = 'json' if wid.startswith('node115-fp-serde3-') else 'rmp'
    lbl = base.get('label', '')
    if sz in (1429, 1415):
        return (fmt, 'bridge_event', 'visit_bytes', 15, None)
    if sz in (560, 546):
        return (fmt, 'valset_update', 'visit_bytes', None, None)
    if sz in (272, 258):
        return (fmt, 'vote_deposit', 'visit_bytes', None, None)
    if sz in (324, 310):
        return (fmt, 'valset_sig', 'visit_bytes', None, None)
    if sz in (230, 204):
        return (fmt, 'valset_only', 'visit_bytes', None, None)
    if sz in (492, 478):
        if 'destination, nonce' in lbl or 'ethTxHash' in lbl:
            return (fmt, 'deposit_req', 'visit_bytes', 8, None)
        if 'destination, usd' in lbl or 'signature' in lbl:
            return (fmt, 'withdrawal_req', 'visit_bytes', 8, None)
        raise ValueError(f'Cannot distinguish 492/478 schema from label for {wid}: {lbl}')
    raise ValueError(f'Unclassified bridge serde window {wid} ({sz} B, {lbl})')


def extract_jt_ncells_from_compiler(md, sbody: bytes, default_ncells: int) -> int:
    """Read the switch bound `cmp reg, imm` directly from the compiler's own bytes."""
    for ins in md.disasm(sbody[:64], 0):
        if ins.mnemonic == 'cmp' and ',' in ins.op_str:
            rhs = ins.op_str.split(',')[1].strip()
            if rhs.startswith('0x') or rhs.isdigit():
                val = int(rhs, 0)
                if 2 <= val <= 64:
                    return val + 1
    return default_ncells


def build_or_check(check_only: bool = False):
    data = (ROOT / TARGET_REL).read_bytes()
    if sha256_bytes(data) != TARGET_SHA:
        raise ValueError('Target ELF SHA-256 mismatch')
    secs = {s['name']: s for s in sections(data)}
    ttext, tro, tdr, trela = secs['.text'], secs['.rodata'], secs['.data.rel.ro'], secs['.rela.dyn']
    ro_bytes = data[tro['offset']:tro['offset'] + tro['size']]
    ro_va = tro['address']
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # Parse .rela.dyn R_X86_64_RELATIVE
    rel_map = {}
    for off in range(trela['offset'], trela['offset'] + trela['size'], 24):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, off)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_offset] = r_addend

    # 1. Independently resolve _Unwind_Resume@plt
    unwind_plt = resolve_unwind_resume_plt(data, secs)

    # 2. Load registry and resolve non-bridge witness targets for GOT + 10 unknown_field/unknown_variant helpers
    bw = load_registry(ROOT)
    by_id_reg = {w['id']: w for w in bw['windows']}
    ev_cache = {}

    # GOT slots from non-bridge orderbook witness node115-fp-serde-23bc530
    gw = by_id_reg[GOT_WITNESS_ID]
    gw_rels = resolve_rels(gw, ev_cache)
    gw_tb = data[ttext['offset'] + gw['start'] - ttext['address']:ttext['offset'] + gw['end'] - ttext['address']]
    got_slots_ordered = []
    for r in gw_rels:
        if r['kind'] == 9:
            disp = struct.unpack_from('<i', gw_tb, r['offset'])[0]
            got_slots_ordered.append(gw['start'] + r['offset'] - r['addend'] + disp)
    if not (len(got_slots_ordered) == 3 and got_slots_ordered[1] == got_slots_ordered[2]):
        raise AssertionError()
    got_from_utf8_lossy = got_slots_ordered[0]
    got_rust_dealloc = got_slots_ordered[1]

    # 10 unknown_field/unknown_variant helpers from independent non-bridge witnesses
    text_helpers = {}
    for key, wid in TEXT_HELPER_WITNESSES.items():
        tw = by_id_reg[wid]
        tw_rels = resolve_rels(tw, ev_cache)
        tw_tb = data[ttext['offset'] + tw['start'] - ttext['address']:ttext['offset'] + tw['end'] - ttext['address']]
        plt32_dests = []
        for r in tw_rels:
            if r['kind'] == 4:
                disp = struct.unpack_from('<i', tw_tb, r['offset'])[0]
                dest = tw['start'] + r['offset'] - r['addend'] + disp
                if ttext['address'] <= dest < ttext['address'] + ttext['size']:
                    plt32_dests.append(dest)
        if not (len(plt32_dests) == 1):
            raise AssertionError(f'Expected 1 .text PLT32 in witness {wid}, got {plt32_dests}')
        text_helpers[key] = plt32_dests[0]

    # Pre-resolve unique BridgeEvent .rodata.cst16 chunks
    be_cst16 = {ch: find_unique_cst16(ro_bytes, ro_va, ch) for _, ch in BRIDGE_EVENT_CST16_RMP}

    # Pre-resolve .data.rel.ro FIELDS/VARIANTS tables per (cgu, schema)
    slice_tables = {}
    for cgu in (0, 1, 2):
        for schema, (_, expected) in SCHEMA_SLICES.items():
            slice_tables[(cgu, schema)] = find_unique_slice_table_in_cgu(data, tro, tdr, rel_map, cgu, expected)

    # Select all 50 target bridge windows
    selected = []
    for w in bw['windows']:
        if w.get('component') != 'bridge' or 'dependency' in w:
            continue
        base = w['prior_candidate'] if w.get('evidence') == f'{PACKET_REL}/comparison.json' else w
        if base['end'] - base['start'] <= 25:
            continue
        if any(k in base.get('evidence', '') for k in ('first-party-byte-census', 'serde-thinlto', 'serde-wave2', 'serde-wave3')):
            selected.append(base)

    selected.sort(key=lambda b: (b['start'], b['id']))
    if not (len(selected) == 50):
        raise AssertionError(f'Expected 50 bridge serde windows, got {len(selected)}')

    placed_buf = bytearray()
    records = []
    previous_entries = []
    delta_windows = []
    total_shift_controls = 0
    total_jt_shift_controls = 0

    for base in selected:
        wid = base['id']
        s, e = base['start'], base['end']
        sz = e - s
        cgu = cgu_of(s)
        tbody = data[ttext['offset'] + s - ttext['address']:ttext['offset'] + e - ttext['address']]
        if not (sha256_bytes(tbody) == base['target_body_sha256']):
            raise AssertionError()

        src_all = (ROOT / base['source']['path']).read_bytes()
        src_off = base['source'].get('offset', 0)
        unlinked = src_all[src_off:src_off + sz]
        if not (sha256_bytes(unlinked) == base['source']['body_sha256']):
            raise AssertionError()

        rels = resolve_rels(base, ev_cache)
        valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}

        fmt, schema, kind_method, jt_default, cst16_spec = classify_window(base, unlinked)
        err_kind, _ = SCHEMA_SLICES[schema]
        dr_va = slice_tables[(cgu, schema)]
        helper_va = text_helpers[(cgu, fmt, err_kind)]

        # Resolve JT if present
        jt_va = None
        if jt_default is not None:
            ncells = extract_jt_ncells_from_compiler(md, unlinked, jt_default)
            jt_va = find_unique_jt(ro_bytes, ro_va, s, valid_offs, ncells)

        cst16_by_off = dict(cst16_spec) if cst16_spec else {}

        # Map each compiler relocation strictly by kind & offset position (zero native reading!)
        got_idx = 0
        plt32_idx = 0
        pc32_list = [r for r in rels if r['kind'] == 2]
        # In every window, the LAST PC32 is the .data.rel.ro FIELDS/VARIANTS slice table;
        # the FIRST PC32 (when jt_va is not None) is the .rodata jump table;
        # any intermediate PC32s (BridgeEvent visit_str) are the .rodata.cst16 SIMD chunks!
        last_pc32_off = pc32_list[-1]['offset']
        first_pc32_off = pc32_list[0]['offset']

        fields = []
        for r in rels:
            off, rkind, addend = r['offset'], r['kind'], r['addend']
            if rkind == 2:
                if off == last_pc32_off:
                    dest, basis = dr_va, f'cgu{cgu}_relro_slice:{schema}'
                elif jt_va is not None and off == first_pc32_off:
                    dest, basis = jt_va, f'blind_rodata_jt:{schema}'
                elif off in cst16_by_off:
                    ch = cst16_by_off[off]
                    dest, basis = be_cst16[ch], f'unique_cst16:{ch.decode("latin1")}'
                else:
                    raise ValueError(f'Unmapped PC32 at off={off} in {wid}')
            elif rkind == 9:
                if got_idx == 0:
                    dest, basis = got_from_utf8_lossy, f'witness_got:{GOT_WITNESS_ID}:from_utf8_lossy'
                else:
                    dest, basis = got_rust_dealloc, f'witness_got:{GOT_WITNESS_ID}:__rust_dealloc'
                got_idx += 1
            elif rkind == 4:
                if plt32_idx == 0:
                    dest, basis = helper_va, f'witness_text:{TEXT_HELPER_WITNESSES[(cgu, fmt, err_kind)]}:{fmt}_unknown_{err_kind}'
                else:
                    dest, basis = unwind_plt, 'elf_rela_plt:_Unwind_Resume@plt'
                plt32_idx += 1
            else:
                raise ValueError(f'Unexpected reloc kind {rkind} in {wid}')
            fields.append({
                'offset': off, 'width': 4, 'kind': rkind, 'addend': addend,
                'destination': dest, 'basis': basis,
            })

        placed = bytearray(unlinked)
        orig_slots = []
        for f in fields:
            off = f['offset']
            orig_slots.append((off, bytes(placed[off:off + 4])))
            disp = f['destination'] + f['addend'] - (s + off)
            struct.pack_into('<i', placed, off, disp)

        cmp_before = compare(unlinked, tbody, rels)
        cmp_after = compare(bytes(placed), tbody, [])
        if not cmp_after['raw_equal']:
            raise ValueError(f'Placement failed raw_equal for {wid}: diffs={cmp_after["raw_difference_offsets"][:10]}')

        # Reversibility control
        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off:off + 4] = orig4
        if not (bytes(reverted) == unlinked):
            raise AssertionError()

        # Negative controls: +8 shift on every placed field, +4 on every JT, 1-bit flip on body
        for f in fields:
            off = f['offset']
            bad = bytearray(placed)
            struct.pack_into('<i', bad, off, (f['destination'] + 8) + f['addend'] - (s + off))
            if not (bytes(bad) != tbody):
                raise AssertionError()
            total_shift_controls += 1
            if f['basis'].startswith('blind_rodata_jt:'):
                bad4 = bytearray(placed)
                struct.pack_into('<i', bad4, off, (f['destination'] + 4) + f['addend'] - (s + off))
                if not (bytes(bad4) != tbody):
                    raise AssertionError()
                total_jt_shift_controls += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        if not (bytes(flipped) != tbody):
            raise AssertionError()

        poff = len(placed_buf)
        placed_buf.extend(placed)
        psha = sha256_bytes(bytes(placed))

        records.append({
            'id': wid,
            'component': 'bridge',
            'cgu': cgu,
            'format': fmt,
            'schema': schema,
            'method': kind_method,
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
    }

    doc = {
        'schema_version': 1,
        'packet': 'RE-001-i3917-bridge-serde-raw-equal',
        'issue': 3917,
        'component': 'bridge',
        'target': {'path': TARGET_REL, 'sha256': TARGET_SHA},
        'tools': {'python': sys.version.split()[0], 'capstone': capstone.__version__},
        'unwind_resume_plt': hex(unwind_plt),
        'got_witness': GOT_WITNESS_ID,
        'got_slots': {
            'from_utf8_lossy': hex(got_from_utf8_lossy),
            '__rust_dealloc': hex(got_rust_dealloc),
        },
        'text_helper_witnesses': {f'cgu{k[0]}_{k[1]}_{k[2]}': {'witness': v, 'va': hex(text_helpers[k])} for k, v in TEXT_HELPER_WITNESSES.items()},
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
        'packet': 'RE-001-i3917-bridge-serde-raw-equal',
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
    merged['evidence_sha256'].update(delta['evidence_sha256'])
    by_id = {w['id']: w for w in delta['windows']}
    merged['windows'] = [by_id.get(w['id'], w) for w in merged['windows']]
    staged = ROOT / 'work/i3917/staged-byte-windows-batch3.json'
    staged.write_text(json.dumps(merged))
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    cov = load_coverage(ROOT, 'work/i3917/staged-byte-windows-batch3.json', components)
    staged.unlink()

    print('BATCH 3 SUMMARY:', json.dumps(summary, indent=2))
    print('STAGED BRIDGE COVERAGE:', json.dumps(cov['components']['bridge'], indent=2))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    build_or_check(check_only=args.check)
