#!/usr/bin/env python3
"""Rebuild and compare three node #115 read precompiles; check their operands."""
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
CRATE = '20evm_identity_batch_2'
# id, label, start, end, symbol, precompile address, component, dependency
BODIES = (
    ('node115-evm-withdrawable-38df640', 'HyperEVM read precompile 0x0803 withdrawable (0x38df640)',
     0x38df640, 0x38dfb4b, CRATE + '12withdrawable17h', 0x803, 'evm', None),
    ('node115-evm-core-user-exists-38e3cf0', 'HyperEVM read precompile 0x0810 core user exists (0x38e3cf0)',
     0x38e3cf0, 0x38e41eb, CRATE + '16core_user_exists17h', 0x810, 'evm', None),
    ('node115-evm-delegator-summary-38e7c90', 'HyperEVM read precompile 0x0805 delegator summary (0x38e7c90)',
     0x38e7c90, 0x38e819b, CRATE + '17delegator_summary17h', 0x805, 'evm', None),
    ('node115-dep-alloy-sol-types-error-drop-38f9750', 'alloy-sol-types Error drop glue (0x38f9750)',
     0x38f9750, 0x38f9825, 'drop_in_place$LT$alloy_sol_types..errors..Error$GT$17h', None, 'foundation', 'vendored-crates'),
)
TABLE, ROWS, ROW = 0x646e4e0, 21, 32
TPOFF32 = 23
# Registered window reached by the users lookup: IndexMapCore::get_index_of.
INDEX_BODY = 0x3ed26e0
ERROR_DROP = 0x38f9750
# Type-check failure helper; its LEA selects the expected type name, then stores the length.
TYPE_CHECK, TYPE_CHECK_LEA, TYPE_NAME = 0x38983b0, 0x389842c, b'(address)'
# Node error vtable and panic location used by the 0x0803 unwrap.
ERROR_VTABLE, ERROR_LAYOUT = 0x648c5f8, (112, 16)
LOCATION, LOCATION_VALUE = 0x648b990, ('l1/src/dex_registry/clearinghouses.rs', 11, 29)
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'wrong_table_address_rejected', 'split_operand_binding_rejected',
            'plain_address_type_rejected', 'wrong_error_layout_rejected', 'wrong_location_rejected')


def _strict_object_pairs_220_0034(pairs):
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
    """Return the candidate FUNC bodies and named relocations from one relocatable object."""
    data = path.read_bytes()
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

    def stable(symbol):
        """Name a relocation target; drop hashes that depend on the checkout path."""
        text = name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))
        text = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', text)
        return re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', text))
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
                    relocations.append({'offset': offset - value, 'width': 4, 'kind': info & 0xffffffff,
                                        'addend': addend, 'symbol': stable(symbols[info >> 32])})
        relocations.sort(key=lambda r: r['offset'])
        found[row[0]] = (body(index)[value:value + size], relocations)
    return found


def rebuild():
    with tempfile.TemporaryDirectory(prefix='evm-batch-2-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_2-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'A candidate body is missing')
        return [found[row[0]] for row in BODIES]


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


def check_table(image, start, address):
    hits = [TABLE + i * ROW for i in range(ROWS)
            if image.read(TABLE + i * ROW, 20) == address.to_bytes(20, 'big')]
    require(len(hits) == 1, 'Precompile address is not unique in the dispatch table')
    require(image.relative.get(hits[0] + 24) == start, 'Dispatch row selects another function')
    return hex(hits[0])


def check_type_name(image, expected=TYPE_NAME):
    code = image.read(TYPE_CHECK_LEA, 19)
    require(code[:3] == b'\x48\x8d\x05' and code[7:15] == b'\x49\x89\x46\x10\x49\xc7\x46\x18',
            'Type-check helper code differs')
    at = TYPE_CHECK_LEA + 7 + struct.unpack('<i', code[3:7])[0]
    name = image.read(at, struct.unpack('<I', code[15:19])[0])
    require(name == expected, f'Decoded type is {name!r}')
    return name.decode()


def check_error_layout(image, expected=ERROR_LAYOUT):
    layout = struct.unpack('<QQ', image.read(ERROR_VTABLE + 8, 16))
    require(layout == expected, f'Node error layout is {layout}')
    return {'drop': hex(image.relative[ERROR_VTABLE]), 'size': layout[0], 'align': layout[1]}


def check_location(image, expected=LOCATION_VALUE):
    length, line, column = struct.unpack('<QII', image.read(LOCATION + 8, 16))
    value = (image.read(image.relative[LOCATION], length).decode(), line, column)
    require(value == expected, f'Panic location is {value}')
    return ':'.join(map(str, value))


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    def only(part):
        hits = [int(va, 16) for name, va in bound.items() if part in name]
        require(len(hits) == 1, f'Expected one operand named {part}')
        return hits[0]
    require(only('get_index_of') == INDEX_BODY, 'Users lookup does not reach the registered index body')
    require(only('alloy_sol_types..errors..Error') == ERROR_DROP, 'Decode error drop differs')
    require(only('type_check_fail_token') == TYPE_CHECK, 'Type-check helper differs')
    values = {int(va, 16) for va in bound.values()}
    require({ERROR_VTABLE, LOCATION} <= values, 'Unwrap operands differ')
    return {'decoded_type': check_type_name(image), 'node_error': check_error_layout(image),
            'unwrap_location': check_location(image)}


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _, address, component, dependency), (body, relocations) in zip(
            BODIES, bodies, strict=True):
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        record = {'id': key, 'label': label, 'component': component, 'start': start, 'end': end,
                  'source_offset': offset, 'target_body_sha256': digest(target), 'source_body_sha256': digest(body),
                  'relocations': relocations, 'comparison': result}
        if dependency:
            record['dependency'] = dependency
        if address:
            record['dispatch_row'] = check_table(image, start, address)
        records.append(record)
        offset += len(body)
    return {'schema_version': 1, 'packet': PACKET.name,
            'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
            'operand_targets': bound, 'callee_facts': check_callees(image, bound), 'records': records}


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
    body, relocations = bodies[0]
    start, size = BODIES[0][2], len(body)
    target = image.read(start, size)
    split = [(b, [dict(r) for r in rows]) for b, rows in bodies]
    first = split[0][1]
    repeated = next(r for r in first if sum(x['symbol'] == r['symbol'] for x in first) > 1)
    next(r for r in split[1][1] if r['symbol'] != repeated['symbol'])['symbol'] = repeated['symbol']
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)['relocation_qualified'],
        not compare(body, target, relocations[1:])['relocation_qualified'],
        rejected(lambda: check_table(image, start, 0x810)),
        rejected(lambda: operands(image, split)),
        rejected(lambda: check_type_name(image, b'address')),
        rejected(lambda: check_error_layout(image, (120, 8))),
        rejected(lambda: check_location(image, (LOCATION_VALUE[0], 12, 29))),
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, 'Rebuild differs from the committed bodies')
    require(build_records(image, bodies) == recorded, 'Recorded comparison differs')
    controls(image, bodies)
    for r in recorded['records']:
        c = r['comparison']
        print(f'PASS {r["start"]:#x}..{r["end"]:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
              f'{len(r["relocations"])} relocations, 0 other differences')
    print(f'PASS {len(recorded["operand_targets"])} operand bindings, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
