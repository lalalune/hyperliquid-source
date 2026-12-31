#!/usr/bin/env python3
"""Rebuild and compare 6 node #115 EVM FDEs (identity batch 8)."""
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

# (id, label, start, end, symbol_substring)
BODIES = (
    ('node115-evm-next-base-fee-42131e0',
     'HyperEVM parent block next base fee clamped to 100_000_000 (0x42131e0)',
     0x42131e0, 0x4213225, 'evm_next_base_fee_42131e0'),
    ('node115-evm-code-by-hash-43c8ec0',
     'HyperEVM EvmDb::code_by_hash_ref contract lookup with EMPTY_BYTECODE fallback (0x43c8ec0)',
     0x43c8ec0, 0x43c8f71, 'evm_code_by_hash_43c8ec0'),
    ('node115-evm-load-code-433c5d0',
     'HyperEVM AccountInfo::load_code twin A with KECCAK_EMPTY fast path (0x433c5d0)',
     0x433c5d0, 0x433c6f3, 'evm_load_code_433c5d0'),
    ('node115-evm-load-code-433c700',
     'HyperEVM AccountInfo::load_code twin B with KECCAK_EMPTY fast path (0x433c700)',
     0x433c700, 0x433c823, 'evm_load_code_433c5d0'),
    ('node115-evm-basic-ref-43c8f80',
     'HyperEVM EvmDb::basic_ref account lookup (0x43c8f80)',
     0x43c8f80, 0x43c90c5, 'evm_basic_ref_43c8f80'),
    ('node115-evm-cache-storage-5be3340',
     'revm CacheState::storage foldhash lookup (0x5be3340)',
     0x5be3340, 0x5be33fd, 'evm_cache_storage_5be3340'),
)

TPOFF32 = 23

# (symbol_substring, target_va, expected_relative_slot_value_or_None)
CALLEES = (
    ('calc_next_block_base_fee', 0x64df860, 0x143e6d0),
    ('14ContractsTable3get', 0x3d48830, None),
    ('13AccountsTable3get', 0x3d48970, None),
    ('_rjem_sdallocx', 0x64df4a0, 0x635de30),
    ('14EMPTY_BYTECODE', 0x64e6c78, 0x64fdfc0),
    ('OnceLock$LT$T$GT$10initialize', 0x435059c, None),
    ('Arc$LT$T$C$A$GT$9drop_slow', 0x64e4fa8, 0x5bde820),
    ('_Unwind_Resume', 0x63f0a50, None),
    ('15map_get_account', 0x5be2460, None),
    ('11FOLD_SECRET', 0x64dfa78, 0x64ffe90),
    ('9hash_u256', 0x5be2d40, None),
    ('12map_get_slot', 0x5be1140, None),
)

KECCAK_EMPTY = bytes.fromhex(
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
)
KECCAK_LO_VA, KECCAK_HI_VA = 0x4537f0, 0x452020

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'wrong_keccak_empty_rejected',
)


def _strict_object_pairs_219_0004(pairs):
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
        rows = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(len(rows) == 1, 'Expected one .rela.dyn')
        self.relative = {}
        for at in range(rows[0]['offset'], rows[0]['offset'] + rows[0]['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def object_functions(path):
    """Return candidate FUNC bodies and named relocations from one ELF object."""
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

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))

    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    found = {}
    for row in BODIES:
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and row[4] in name(s[0])]
        if not hits:
            continue
        require(len(hits) == 1, f'Ambiguous candidate symbol {row[4]}')
        _, _, _, index, value, size = hits[0]
        relocations = []
        for i, head in enumerate(heads):
            if head[1] != 4 or head[7] != index:
                continue
            rows = body(i)
            for at in range(0, len(rows), 24):
                offset, info, addend = struct.unpack_from('<QQq', rows, at)
                if value <= offset < value + size:
                    relocations.append({
                        'offset': offset - value,
                        'width': 4,
                        'kind': info & 0xffffffff,
                        'addend': addend,
                        'symbol': raw(symbols[info >> 32]),
                    })
        relocations.sort(key=lambda r: r['offset'])
        found[row[0]] = (body(index)[value:value + size], relocations)
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    out = []
    for raw_body, relocations in bodies:
        new_rels = []
        for r in relocations:
            rc = dict(r)
            short = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', rc['symbol'])
            short = re.sub(r'\.LCPI\d+_', '.LCPI_', short)
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if rc['symbol'] not in seen:
                seen.append(rc['symbol'])
            rc['symbol'] = f'{short}#{seen.index(rc["symbol"]) + 1}'
            new_rels.append(rc)
        out.append((raw_body, new_rels))
    return out


def rebuild():
    with tempfile.TemporaryDirectory(prefix='evm-batch-8-tg-') as tmp_tg, \
         tempfile.TemporaryDirectory(prefix='evm-batch-8-ch-') as tmp_ch:
        env = dict(
            os.environ,
            RUSTFLAGS='-C save-temps -A warnings',
            CARGO_TARGET_DIR=tmp_tg,
            CARGO_HOME=tmp_ch,
        )
        subprocess.run(
            ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
             '--manifest-path', str(PACKET / 'harness/Cargo.toml'),
             '--bin', 'evm_identity_batch_8'],
            check=True,
            env=env,
        )
        found = {}
        for path in sorted((Path(tmp_tg) / 'release/deps').glob('evm_identity_batch_8-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, f'Missing candidate bodies: {set(row[0] for row in BODIES) - set(found)}')
        return number_symbols([found[row[0]] for row in BODIES])


def operands(image, bodies):
    """Across all bodies, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for row, (_, relocations) in zip(BODIES, bodies, strict=True):
        for r in relocations:
            field = row[2] + r['offset']
            value = struct.unpack('<i', image.read(field, 4))[0] - r['addend']
            destination = value if r['kind'] == TPOFF32 else field + value
            require(bound.setdefault(r['symbol'], destination) == destination,
                    f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_keccak_empty(image, lo_va=KECCAK_LO_VA, hi_va=KECCAK_HI_VA):
    got = image.read(lo_va, 16) + image.read(hi_va, 16)
    require(got == KECCAK_EMPTY, 'KECCAK_EMPTY rodata halves differ')
    return got.hex()


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    for part, va, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [va], f'Operand {part} differs: got {[hex(h) for h in hits]} want {va:#x}')
        require(selected is None or image.relative.get(va) == selected,
                f'Slot of {part} selects {image.relative.get(va)} want {selected}')
    vas = {int(v, 16) for v in bound.values()}
    require(KECCAK_LO_VA in vas and KECCAK_HI_VA in vas, 'KECCAK_EMPTY operand missing')
    return {'keccak_empty_hex': check_keccak_empty(image)}


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _), (body, relocations) in zip(BODIES, bodies, strict=True):
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        records.append({
            'id': key,
            'label': label,
            'component': 'evm',
            'start': start,
            'end': end,
            'source_offset': offset,
            'target_body_sha256': digest(target),
            'source_body_sha256': digest(body),
            'relocations': relocations,
            'comparison': result,
        })
        offset += len(body)
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'operand_targets': bound,
        'callee_facts': check_callees(image, bound),
        'records': records,
    }


def load(recorded):
    data = (PACKET / 'body.bin').read_bytes()
    require(len(data) == sum(r['end'] - r['start'] for r in recorded['records']), 'body.bin length differs')
    return [(data[r['source_offset']:r['source_offset'] + r['end'] - r['start']], r['relocations'])
            for r in recorded['records']]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, bodies):
    body1, rels1 = bodies[1]  # 0x43c8ec0
    start1, size1 = BODIES[1][2], len(body1)
    target1 = image.read(start1, size1)
    split = [dict(r) for r in rels1]
    split[-1]['symbol'] = split[0]['symbol']
    split_bodies = list(bodies)
    split_bodies[1] = (body1, split)
    bound = operands(image, bodies)
    contracts_key = next(k for k in bound if '14ContractsTable3get' in k)
    results = (
        not compare(bytes([body1[0] ^ 1]) + body1[1:], target1, rels1)['relocation_qualified'],
        rejected(lambda: compare(body1[:-1], target1, rels1)),
        not compare(body1, image.read(start1 + 16, size1), rels1)['relocation_qualified'],
        not compare(body1, target1, rels1[1:])['relocation_qualified'],
        rejected(lambda: operands(image, split_bodies)),
        rejected(lambda: check_callees(image, dict(bound, **{contracts_key: '0x3d48700'}))),
        rejected(lambda: check_keccak_empty(image, lo_va=KECCAK_LO_VA + 1)),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed bodies from source')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        bodies = rebuild()
        (PACKET / 'body.bin').write_bytes(b''.join(b for b, _ in bodies))
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, bodies), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
    require(build_records(image, bodies) == recorded, 'Recorded comparison differs')
    controls(image, bodies)
    total_b = sum(r['comparison']['bytes'] for r in recorded['records'])
    total_raw = sum(r['comparison']['raw_equal_bytes'] for r in recorded['records'])
    total_rel = sum(len(r['relocations']) for r in recorded['records'])
    for r in recorded['records']:
        c = r['comparison']
        print(f'PASS {r["start"]:#x}..{r["end"]:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
              f'{len(r["relocations"])} relocations, 0 other differences')
    print(f'PASS {len(recorded["records"])} FDEs ({total_b} B, {total_raw} raw-equal, {total_rel} relocations), '
          f'{len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
