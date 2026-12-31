#!/usr/bin/env python3
"""Rebuild and compare the node #115 spot balance read precompile."""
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
# id, label, start, end, symbol
BODIES = (
    ('node115-evm-spot-balance-38e4880', 'HyperEVM read precompile 0x0801 spot balance (0x38e4880)',
     0x38e4880, 0x38e506c, '20evm_identity_batch_612spot_balance17h'),
)
TABLE, ROWS, ROW, ADDRESS = 0x646e4e0, 21, 32, 0x801
TPOFF32 = 23
# Operand symbol part, target address or import slot, and the function the slot selects.
CALLEES = (
    ('decode_user_u64', 0x3897020, None),
    ('alloy_sol_types..errors..Error', 0x38f9750, None),
    ('6assets7resolve', 0x64e5b38, 0x46aac00),
    ('6errors8describe', 0x46de430, None),
    ('From$LT$errors..NodeError', 0x64e9570, 0x3d4eb60),
    ('drop_in_place$LT$errors..NodeError', 0x3d57b80, None),
    ('8Accounts3get', 0x4716cc0, None),
    ('16binary_search_by', 0x45584b0, None),
    ('EMPTY_ACCOUNT', 0x64fd958, None),
    ('once5futexNtB5_4Once4call', 0x64df9f0, 0x5c87d50),
    ('panic_message', 0x452a890, None),
)
# Caller location of the bounds check on the pair table.
LOCATION, WHERE = 0x646e470, ('l1/src/spot_meta.rs', 590, 25)
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'wrong_table_address_rejected', 'split_operand_binding_rejected',
            'wrong_search_callee_rejected', 'wrong_location_rejected')


def _strict_object_pairs_224_0234(pairs):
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
    with tempfile.TemporaryDirectory(prefix='evm-batch-6-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps -A warnings', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_6-*.o')):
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


def check_location(image, va=LOCATION, expected=WHERE):
    length, line, column = struct.unpack('<QII', image.read(va + 8, 16))
    value = (image.read(image.relative[va], length).decode(), line, column)
    require(value == expected, f'Caller location is {value}')
    return ':'.join(map(str, value))


def check_table(image, address=ADDRESS):
    hits = [TABLE + i * ROW for i in range(ROWS)
            if image.read(TABLE + i * ROW, 20) == address.to_bytes(20, 'big')]
    require(len(hits) == 1, 'Precompile address is not unique in the dispatch table')
    require(image.relative.get(hits[0] + 24) == BODIES[0][2], 'Dispatch row selects another function')
    return hex(hits[0])


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    for part, va, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [va], f'Operand {part} differs')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
    require(LOCATION in {int(va, 16) for va in bound.values()}, 'Location operand differs')
    return {'dispatch_row': check_table(image), 'location': check_location(image)}


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _), (body, relocations) in zip(BODIES, bodies, strict=True):
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        records.append({'id': key, 'label': label, 'component': 'evm', 'start': start, 'end': end,
                        'source_offset': offset, 'target_body_sha256': digest(target),
                        'source_body_sha256': digest(body), 'relocations': relocations, 'comparison': result})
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
    split = [dict(r) for r in relocations]
    split[-1]['symbol'] = split[0]['symbol']
    bound = operands(image, bodies)
    search = next(k for k in bound if 'binary_search_by' in k)
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)['relocation_qualified'],
        not compare(body, target, relocations[1:])['relocation_qualified'],
        rejected(lambda: check_table(image, 0x811)),
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{search: '0x455b7b0'}))),
        rejected(lambda: check_location(image, expected=(WHERE[0], WHERE[1] + 1, WHERE[2]))),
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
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
