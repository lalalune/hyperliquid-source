#!/usr/bin/env python3
"""Rebuild and compare node #115 0x44daf80, a 32-byte base58 or 0x-hex value parser."""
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

# id, label, start, end, symbol path inside the mangled name
BODIES = [
    ['node115-action-dispatch-hash32-parse-44daf80', 'Parse a 32-byte value from a string: base58 via bs58 into_vec when the flag is set, else 0x hex of at most 64 digits left-padded to 64; any failure is one unit L1Error variant (0x44daf80)', 0x44daf80, 0x44db1c4, '4hash12parse_hash32'],
]

TPOFF32 = 23

# symbol_substring, target_va, expected_relative_slot_value_or_None

FORMAT_TEMPLATE_VA = 0x7d310d
FORMAT_TEMPLATE = bytes.fromhex('023078c330000028400000')  # rustc 1.95 template of the string 0x{:0>64}
ALPHABET_VA = 0x7d3118
BASE58 = b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
DECODE_TABLE = bytes([BASE58.index(c) if c in BASE58 else 0xff for c in range(128)])

CALLEES = [
    ['DecodeTarget$GT$11decode_with', 0x3d9e6a0, None],
    ['L1Error', 0x44e0810, None],
    ['core..fmt..Display', 0x46dd7f0, None],
    ['format12format_inner', 0x64df6e8, 0x141e3a0],
    ['decode_to_slice_inner', 0x64e1e48, 0x167a9c0],
    ['_rjem_sdallocx', 0x64df4a0, 0x635de30],
    ['_Unwind_Resume', 0x63f0a50, None],
    ['Lanon.1#', FORMAT_TEMPLATE_VA, None],
    ['Lanon.2#', ALPHABET_VA, None],
]

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'swapped_callees_rejected',
)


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
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and name(s[0]).startswith('_ZN')
                and row[4] in name(s[0])]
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
    with tempfile.TemporaryDirectory(prefix='hash32-parse-tg-') as tmp_tg:
        env = dict(
            os.environ,
            RUSTFLAGS='',
            CARGO_TARGET_DIR=tmp_tg,
            CARGO_INCREMENTAL='0',
        )
        subprocess.run(
            ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet',
             '--manifest-path', str(PACKET / 'harness/Cargo.toml'),
             '--bin', 'hash32_parse_44daf80', '--', '-C', 'save-temps', '-A', 'warnings'],
            check=True,
            env=env,
        )
        found = {}
        for path in sorted((Path(tmp_tg) / 'release/deps').glob('hash32_parse_44daf80-*.o')):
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


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    for part, va, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [va], f'Operand {part} differs: got {[hex(h) for h in hits]} want {va:#x}')
        require(selected is None or image.relative.get(va) == selected,
                f'Slot of {part} selects {image.relative.get(va)} want {selected}')
    require(image.read(FORMAT_TEMPLATE_VA, len(FORMAT_TEMPLATE)) == FORMAT_TEMPLATE, 'format template differs')
    require(image.read(ALPHABET_VA, 186) == DECODE_TABLE + BASE58, 'bs58 Bitcoin alphabet differs')
    return {'operands_checked': len(CALLEES), 'format_template_va': hex(FORMAT_TEMPLATE_VA),
            'bs58_alphabet_va': hex(ALPHABET_VA)}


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
            'component': 'action-dispatch',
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
    body0, rels0 = bodies[0]  # 0x44daf80
    start0, size0 = BODIES[0][2], len(body0)
    target0 = image.read(start0, size0)
    split = [dict(r) for r in rels0]
    split[-1]['symbol'] = split[0]['symbol']
    bound = operands(image, bodies)
    tree_key = next(k for k in bound if 'decode_with' in k)
    deque_key = next(k for k in bound if 'L1Error' in k)
    results = (
        not compare(bytes([body0[0] ^ 1]) + body0[1:], target0, rels0)['relocation_qualified'],
        rejected(lambda: compare(body0[:-1], target0, rels0)),
        not compare(body0, image.read(start0 + 16, size0), rels0)['relocation_qualified'],
        not compare(body0, target0, rels0[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body0, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{tree_key: '0x3d9e6b0'}))),
        rejected(lambda: check_callees(image, dict(bound, **{tree_key: bound[deque_key], deque_key: bound[tree_key]}))),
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
    recorded = json.loads((PACKET / 'records.json').read_text())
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
