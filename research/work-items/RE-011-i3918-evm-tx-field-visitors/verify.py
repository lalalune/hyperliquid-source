#!/usr/bin/env python3
"""Rebuild and compare 10 uncovered node #115 EVM transaction field-identifier visitors (6,948 B)."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# (id, label, start, end, func_key, jump_table_va, jt_entries, proved_referrer)
WINDOWS = (
    ('node115-evm-tx-legacy-visit-str-4440c80',
     'TxLegacyWire field identifier visit_str (0x4440c80)',
     0x4440c80, 0x4440d7a, 'legacy_visit_str', 0x7cc2e4, 7, 0x30aad80),
    ('node115-evm-tx-legacy-visit-str-5ae1eb0',
     'TxLegacyWire field identifier visit_str (0x5ae1eb0)',
     0x5ae1eb0, 0x5ae1faa, 'legacy_visit_str', 0x93c7ac, 7, 0x4c14dd0),
    ('node115-evm-tx-eip2930-visit-str-4441c40',
     'TxEip2930Wire field identifier visit_str (0x4441c40)',
     0x4441c40, 0x4441d64, 'eip2930_visit_str', 0x7cc428, 9, 0x30b3750),
    ('node115-evm-tx-eip2930-visit-str-5ae2550',
     'TxEip2930Wire field identifier visit_str (0x5ae2550)',
     0x5ae2550, 0x5ae2674, 'eip2930_visit_str', 0x93c860, 9, 0x48b4770),
    ('node115-evm-tx-eip1559-visit-bytes-4441640',
     'TxEip1559Wire field identifier visit_bytes (0x4441640)',
     0x4441640, 0x444195e, 'eip1559_visit_bytes', 0x7cc344, 19, 0x30c2690),
    ('node115-evm-tx-eip1559-visit-bytes-5ae20c0',
     'TxEip1559Wire field identifier visit_bytes (0x5ae20c0)',
     0x5ae20c0, 0x5ae23de, 'eip1559_visit_bytes', 0x93c7c8, 19, 0x49614a0),
    ('node115-evm-tx-eip4844-visit-bytes-4441ea0',
     'TxEip4844Wire field identifier visit_bytes (0x4441ea0)',
     0x4441ea0, 0x4442328, 'eip4844_visit_bytes', 0x7cc470, 19, 0x336b5d0),
    ('node115-evm-tx-eip4844-visit-bytes-5ae2680',
     'TxEip4844Wire field identifier visit_bytes (0x5ae2680)',
     0x5ae2680, 0x5ae2b08, 'eip4844_visit_bytes', 0x93c884, 19, 0x4af5c80),
    ('node115-evm-tx-eip7702-visit-bytes-44426d0',
     'TxEip7702Wire field identifier visit_bytes (0x44426d0)',
     0x44426d0, 0x4442a9e, 'eip7702_visit_bytes', 0x7cc554, 19, 0x30acbc0),
    ('node115-evm-tx-eip7702-visit-bytes-5ae2ce0',
     'TxEip7702Wire field identifier visit_bytes (0x5ae2ce0)',
     0x5ae2ce0, 0x5ae30ae, 'eip7702_visit_bytes', 0x93c91c, 19, 0x4905bb0),
)

FUNC_KEYS = (
    'legacy_visit_str',
    'eip2930_visit_str',
    'eip1559_visit_bytes',
    'eip4844_visit_bytes',
    'eip7702_visit_bytes',
)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'wrong_jump_table_va_rejected',
    'altered_jump_table_entry_rejected',
    'mutated_to_literal_rejected',
    'mutated_gas_limit_alias_rejected',
    'mutated_blob_hashes_byte_rejected',
    'swapped_field_discriminant_rejected',
)


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(digest(data) == TARGET_SHA, 'Target digest differs')
        self.data = data
        self.sections = sections(data)

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def object_functions(path):
    """Return candidate FUNC bodies, relocations, and jump-table target offsets from one ELF object."""
    data = path.read_bytes()
    if data[:4] != b'\x7fELF':
        return {}
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]

    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return {}
    strings = body(heads[symtab][6])
    shstrings = body(shstrndx)

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], shstrings)

    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    sec_relas = {}
    for i, head in enumerate(heads):
        if head[1] != 4:
            continue
        rows = body(i)
        entries = []
        for at in range(0, len(rows), 24):
            offset, info, addend = struct.unpack_from('<QQq', rows, at)
            entries.append((offset, info & 0xffffffff, addend, raw(symbols[info >> 32])))
        sec_relas[head[7]] = entries

    sec_by_name = {name(h[0], shstrings): i for i, h in enumerate(heads)}
    found = {}
    for key in FUNC_KEYS:
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and key in name(s[0])]
        if not hits:
            continue
        require(len(hits) == 1, f'Expected one symbol for {key}')
        _, _, _, index, value, size = hits[0]
        relocations = []
        for offset, kind, addend, sym in sec_relas.get(index, ()):
            if value <= offset < value + size:
                short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', sym))
                relocations.append({
                    'offset': offset - value,
                    'width': 4,
                    'kind': kind,
                    'addend': addend,
                    'symbol': short,
                    'raw_symbol': sym,
                })
        relocations.sort(key=lambda r: r['offset'])
        require(len(relocations) == 1, f'Expected 1 jump-table relocation for {key}')
        jt_sec_name = relocations[0].pop('raw_symbol')
        jt_sec = sec_by_name[jt_sec_name]
        jt_relas = sorted(sec_relas[jt_sec], key=lambda x: x[0])
        # Each R_X86_64_PC32 entry at offset 4*i has addend = target_offset + 4*i -> target_offset = addend - offset.
        jt_offsets = [addend - off for off, kind, addend, _ in jt_relas]
        found[key] = (body(index)[value:value + size], relocations, jt_offsets)
    return found


def cargo(command, *extra, capture=False, visit=None):
    with tempfile.TemporaryDirectory(prefix='evm-tx-visitors-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('evm_tx_field_visitors-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == set(FUNC_KEYS), f'Missing candidate bodies: {set(FUNC_KEYS) - set(found)}')
        return {k: found[k] for k in FUNC_KEYS}
    return cargo('rustc', '--', '-Csave-temps', '-Clinker=true', visit=visit)


def check_jump_table(image, start, jt_va, expected_offsets):
    raw = image.read(jt_va, 4 * len(expected_offsets))
    actual = [struct.unpack_from('<i', raw, 4 * i)[0] + jt_va - start for i in range(len(expected_offsets))]
    require(actual == expected_offsets, f'Jump table at {jt_va:#x} differs: {actual} != {expected_offsets}')
    return actual


def build_records(image, compiled):
    _, rows = eh_frame_records(image.data, image.sections)
    fde_map = {r['start']: r['end'] for r in rows}
    offsets = {}
    cursor = 0
    for k in FUNC_KEYS:
        offsets[k] = cursor
        cursor += len(compiled[k][0])

    records = []
    for wid, label, start, end, key, jt_va, jt_count, referrer in WINDOWS:
        require(fde_map.get(start) == end, f'{wid} is not one complete FDE')
        require(referrer in fde_map, f'{wid} referrer {referrer:#x} is not an FDE start')
        body, relocations, jt_offsets = compiled[key]
        require(len(jt_offsets) == jt_count, f'{wid} jump-table length {len(jt_offsets)} != {jt_count}')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{wid} differs outside relocations')
        # Resolve the single PC32 jump-table relocation against Node #115.
        r0 = relocations[0]
        field_va = start + r0['offset']
        resolved_jt = field_va + struct.unpack('<i', image.read(field_va, 4))[0] - r0['addend']
        require(resolved_jt == jt_va, f'{wid} jump-table VA {resolved_jt:#x} != {jt_va:#x}')
        check_jump_table(image, start, jt_va, jt_offsets)
        records.append({
            'id': wid,
            'label': label,
            'component': 'evm',
            'func_key': key,
            'start': start,
            'end': end,
            'proved_referrer': hex(referrer),
            'source_offset': offsets[key],
            'source_length': len(body),
            'target_body_sha256': digest(target),
            'source_body_sha256': digest(body),
            'jump_table_va': hex(jt_va),
            'jump_table_offsets': jt_offsets,
            'relocations': relocations,
            'comparison': result,
        })
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'records': records,
    }


def load(recorded):
    data = (PACKET / 'bodies.bin').read_bytes()
    compiled = {}
    seen_end = 0
    for r in recorded['records']:
        k = r['func_key']
        off, ln = r['source_offset'], r['source_length']
        seen_end = max(seen_end, off + ln)
        entry = (data[off:off + ln], r['relocations'], r['jump_table_offsets'])
        if k in compiled:
            require(compiled[k] == entry, f'Inconsistent stored body for {k}')
        else:
            compiled[k] = entry
    require(len(data) == seen_end, 'bodies.bin length differs')
    return {k: compiled[k] for k in FUNC_KEYS}


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, compiled):
    b_leg, r_leg, jt_leg = compiled['legacy_visit_str']
    b_4844, r_4844, _ = compiled['eip4844_visit_bytes']
    t_leg = image.read(0x4440c80, len(b_leg))
    t_4844 = image.read(0x4441ea0, len(b_4844))

    def edit_unique(buf, old, new):
        require(buf.count(old) == 1, f'{old.hex()} is not unique')
        return buf.replace(old, new)

    # Mutate "to" literal 0x6f74 -> 0x7074 in TxLegacy visit_str.
    mut_to = edit_unique(b_leg, b'\x66\x81\x3e\x74\x6f', b'\x66\x81\x3e\x74\x70')
    # Mutate "gasLimit" 8-byte literal in TxLegacy visit_str.
    mut_gl = edit_unique(b_leg, b'gasLimit', b'gasLimix')
    # Mutate 'b' comparison on blobVersionedHashes in TxEip4844 visit_bytes (`cmp BYTE PTR [rsi+0x4], 0x56` -> 0x57).
    mut_blob = edit_unique(b_4844, b'\x80\x7e\x04\x56', b'\x80\x7e\x04\x57')
    # Swap LegacyField::To discriminant `mov cl, 4` -> `mov cl, 5`.
    swap_disc = edit_unique(b_leg, b'\xb1\x04\x88\x48\x01', b'\xb1\x05\x88\x48\x01')

    bad_jt = list(jt_leg)
    bad_jt[0] += 1

    results = (
        not compare(bytes([b_leg[0] ^ 1]) + b_leg[1:], t_leg, r_leg)['relocation_qualified'],
        rejected(lambda: compare(b_leg[:-1], t_leg, r_leg)),
        not compare(b_leg, image.read(0x4440c80 + 16, len(b_leg)), r_leg)['relocation_qualified'],
        not compare(b_leg, t_leg, [])['relocation_qualified'],
        rejected(lambda: check_jump_table(image, 0x4440c80, 0x7cc2e4 + 4, jt_leg)),
        rejected(lambda: check_jump_table(image, 0x4440c80, 0x7cc2e4, bad_jt)),
        not compare(mut_to, t_leg, r_leg)['relocation_qualified'],
        not compare(mut_gl, t_leg, r_leg)['relocation_qualified'],
        not compare(mut_blob, t_4844, r_4844)['relocation_qualified'],
        not compare(swap_disc, t_leg, r_leg)['relocation_qualified'],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def expected_behavior():
    str_cases = (
        '', 't', 'to', 'To', 'tO', 'tx',
        'gas', 'Gas', 'gaS', 'gas!',
        'nonce', 'Nonce', 'noncE', 'value', 'valuE', 'input', 'inpuT', 'other',
        'chainId', 'chainid', 'chainID', 'chainI_',
        'gasPrice', 'gasprice', 'gasLimit', 'gaslimit', 'gasLimiT',
        'accessList', 'accesslist', 'accessLisT',
        'maxFeePerGas', 'maxFeePerGaS',
        'maxFeePerBlobGas', 'maxFeePerBlobGaS',
        'authorizationList', 'authorizationLisT',
        'blobVersionedHashes', 'blobVersionedHasheS',
        'maxPriorityFeePerGas', 'maxPriorityFeePerGaS',
        'aaaaaaaaaaaaaaaaaaaaaaa',
    )
    m_leg = {'chainId': 0, 'nonce': 1, 'gasPrice': 2, 'gas': 3, 'gasLimit': 3, 'to': 4, 'value': 5, 'input': 6}
    m_2930 = {'chainId': 0, 'nonce': 1, 'gasPrice': 2, 'gas': 3, 'gasLimit': 3, 'to': 4, 'value': 5, 'accessList': 6, 'input': 7}
    m_1559 = {'chainId': 0, 'nonce': 1, 'gas': 2, 'gasLimit': 2, 'maxFeePerGas': 3, 'maxPriorityFeePerGas': 4, 'to': 5, 'value': 6, 'accessList': 7, 'input': 8}
    m_4844 = {'chainId': 0, 'nonce': 1, 'gas': 2, 'gasLimit': 2, 'maxFeePerGas': 3, 'maxPriorityFeePerGas': 4, 'to': 5, 'value': 6, 'accessList': 7, 'blobVersionedHashes': 8, 'maxFeePerBlobGas': 9, 'input': 10}
    m_7702 = {'chainId': 0, 'nonce': 1, 'gas': 2, 'gasLimit': 2, 'maxFeePerGas': 3, 'maxPriorityFeePerGas': 4, 'to': 5, 'value': 6, 'accessList': 7, 'authorizationList': 8, 'input': 9}
    out = []
    for s in str_cases:
        out.append(f'str {s}: {m_leg.get(s, 7)} {m_2930.get(s, 8)} {m_1559.get(s, 9)} {m_4844.get(s, 11)} {m_7702.get(s, 10)}')
    for idx in range(6):
        out.append(f'raw {idx}: 9 11 10')
    return out


def check_behavior():
    want = expected_behavior()
    got = cargo('run', '--features', 'run', capture=True).splitlines()
    require(got == want, 'Executed visitor behavior differs from Python model')
    return len(want)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write bodies.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='reproduce all bodies from source and run behavioral check')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        compiled = rebuild()
        (PACKET / 'bodies.bin').write_bytes(b''.join(compiled[k][0] for k in FUNC_KEYS))
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, compiled), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
    compiled = load(recorded)
    if args.rebuild:
        require(rebuild() == compiled, 'Rebuild differs from committed bodies')
        print(f'PASS {check_behavior()} executed field-visitor test vectors match Python model')
    require(build_records(image, compiled) == recorded, 'Recorded comparison differs')
    controls(image, compiled)
    total_b = sum(r['comparison']['bytes'] for r in recorded['records'])
    total_raw = sum(r['comparison']['raw_equal_bytes'] for r in recorded['records'])
    total_rel = sum(len(r['relocations']) for r in recorded['records'])
    total_jt = sum(len(r['jump_table_offsets']) for r in recorded['records'])
    for r in recorded['records']:
        c = r['comparison']
        print(f'PASS {r["start"]:#x}..{r["end"]:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
              f'{len(r["relocations"])} reloc (jt {r["jump_table_va"]}, {len(r["jump_table_offsets"])} entries), '
              f'0 other differences')
    print(f'PASS {len(recorded["records"])} FDEs ({total_b} B, {total_raw} raw-equal, {total_rel} relocations, '
          f'{total_jt} jump-table entries), {len(CONTROLS)} controls' + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
