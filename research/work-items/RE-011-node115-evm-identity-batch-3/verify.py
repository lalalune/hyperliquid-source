#!/usr/bin/env python3
"""Rebuild and compare four node #115 asset read precompiles and their error conversion."""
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
CRATE = '20evm_identity_batch_3'
# id, label, start, end, symbol, precompile address
BODIES = (
    ('node115-evm-mark-px-38e76f0', 'HyperEVM read precompile 0x0806 perp mark price (0x38e76f0)',
     0x38e76f0, 0x38e7c86, CRATE + '7mark_px17h', 0x806),
    ('node115-evm-oracle-px-38e8e40', 'HyperEVM read precompile 0x0807 perp oracle price (0x38e8e40)',
     0x38e8e40, 0x38e93d5, CRATE + '9oracle_px17h', 0x807),
    ('node115-evm-spot-px-38e35f0', 'HyperEVM read precompile 0x0808 spot price (0x38e35f0)',
     0x38e35f0, 0x38e3b36, CRATE + '7spot_px17h', 0x808),
    ('node115-evm-bbo-38e0100', 'HyperEVM read precompile 0x080e best bid and offer (0x38e0100)',
     0x38e0100, 0x38e0693, CRATE + '3bbo17h', 0x80e),
    ('node115-evm-node-error-to-halt-3d4eb60', 'Node error to precompile halt conversion (0x3d4eb60)',
     0x3d4eb60, 0x3d4ebb4, 'From$LT$errors..NodeError$GT$$GT$4from17h', None),
)
TABLE, ROWS, ROW = 0x646e4e0, 21, 32
TPOFF32 = 23
# Callees fixed by earlier packets or by this one.
CALLEES = {'decode_asset': 0x3896ec0, 'alloy_sol_types..errors..Error': 0x38f9750,
           'panic_message': 0x452a890, '6assets7resolve': 0x64e5b38}
# Imported slot that the 0x0808 callback uses for the conversion body.
CONVERSION_SLOT, CONVERSION = 0x64e9570, 0x3d4eb60
# The type-check failure helper selects the expected type name, then stores the length.
TYPE_CHECK_LEA, TYPE_NAME = 0x3897b8c, b'(uint32)'
# Panic locations of the two unwraps and the two row lookups.
LOCATIONS = {0x648b990: ('l1/src/dex_registry/clearinghouses.rs', 11, 29),
             0x6483e08: ('l1/src/dex_registry/perp_dex.rs', None, None),
             0x646e3e0: ('l1/src/clearinghouse/oracle/oracle.rs', None, None),
             0x646e458: ('l1/src/clearinghouse/oracle/oracle.rs', None, None),
             0x647dc08: ('l1/src/books.rs', None, None)}
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'wrong_table_address_rejected', 'split_operand_binding_rejected',
            'wrong_argument_type_rejected', 'wrong_location_rejected', 'wrong_conversion_slot_rejected')


def _strict_object_pairs_221_0104(pairs):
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
                    relocations.append({'offset': offset - value, 'width': 4, 'kind': info & 0xffffffff,
                                        'addend': addend, 'symbol': raw(symbols[info >> 32])})
        relocations.sort(key=lambda r: r['offset'])
        found[row[0]] = (body(index)[value:value + size], relocations)
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    for _, relocations in bodies:
        for r in relocations:
            short = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', r['symbol'])
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if r['symbol'] not in seen:
                seen.append(r['symbol'])
            r['symbol'] = f'{short}#{seen.index(r["symbol"]) + 1}'
    return bodies


def rebuild():
    with tempfile.TemporaryDirectory(prefix='evm-batch-3-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_3-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'A candidate body is missing')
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


def check_location(image, va, expected):
    length, line, column = struct.unpack('<QII', image.read(va + 8, 16))
    value = (image.read(image.relative[va], length).decode(), line, column)
    require(value[0] == expected[0] and expected[1:] in ((None, None), value[1:]), f'Panic location is {value}')
    return ':'.join(map(str, value))


def check_conversion(image, slot=CONVERSION_SLOT):
    require(image.relative.get(slot) == CONVERSION, 'Conversion slot selects another function')
    return hex(slot)


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    for part, va in CALLEES.items():
        hits = [int(v, 16) for name, v in bound.items() if part in name]
        require(hits == [va], f'Operand {part} differs')
    values = {int(va, 16) for va in bound.values()}
    require(CONVERSION_SLOT in values and set(LOCATIONS) <= values, 'Conversion or location operands differ')
    return {'decoded_type': check_type_name(image), 'conversion_slot': check_conversion(image),
            'locations': {hex(va): check_location(image, va, want) for va, want in LOCATIONS.items()}}


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _, address), (body, relocations) in zip(
            BODIES, bodies, strict=True):
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        record = {'id': key, 'label': label, 'component': 'evm', 'start': start, 'end': end,
                  'source_offset': offset, 'target_body_sha256': digest(target), 'source_body_sha256': digest(body),
                  'relocations': relocations, 'comparison': result}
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
        rejected(lambda: check_table(image, start, 0x807)),
        rejected(lambda: operands(image, split)),
        rejected(lambda: check_type_name(image, b'(uint64)')),
        rejected(lambda: check_location(image, 0x648b990, (LOCATIONS[0x648b990][0], 12, 29))),
        rejected(lambda: check_conversion(image, 0x64e5b38)),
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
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
