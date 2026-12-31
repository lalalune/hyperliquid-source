#!/usr/bin/env python3
"""Rebuild and compare the node #115 EVM table loader."""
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
    ('node115-evm-tables-load-38c2690', 'Load the three EVM state tables and cached hashes (0x38c2690)',
     0x38c2690, 0x38c2a3e, '9EvmTables4load17h'),
)
TPOFF32 = 23
# Operand symbol part, target address or import slot, and the function the slot selects.
CALLEES = (
    ('node_db9read_json', 0x422e730, None),
    ('open#1', 0x3d4cbe0, None), ('open#2', 0x3d4c7c0, None), ('open#3', 0x3d4d000, None),
    ('load_table#1', 0x3c27f30, None), ('load_table#2', 0x3c284f0, None), ('load_table#3', 0x3c28210, None),
    ('write_hashes', 0x38c2580, None),
    ('format12format_inner', 0x64df6e8, 0x141e3a0),
    ('once5futexNtB5_4Once4call', 0x64df9f0, 0x5c87d50),
    ('9drop_slow', 0x64e6ec8, 0x457c3f0),
    ('node_db6CONFIG', 0x64f01c0, None),
)
# Compiled format template: one argument, then 15 literal bytes.
TEMPLATE, TEXT = 0x44f3c9, b'\xc0\x0f/lt_hashes.json\0'
LOCATION, WHERE = 0x646e818, ('l1/src/evm/evm_db.rs', 189, 67)
# The two callers pass the checkpoint row and reach the loader through this slot.
LOADER_SLOT = 0x64e9528
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'split_operand_binding_rejected', 'swapped_tables_rejected',
            'wrong_template_rejected', 'wrong_location_rejected', 'wrong_loader_slot_rejected')


def _strict_object_pairs_222_0134(pairs):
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
    with tempfile.TemporaryDirectory(prefix='evm-batch-5-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps -A warnings', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_5-*.o')):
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


def check_template(image, va=TEMPLATE, expected=TEXT):
    require(image.read(va, len(expected)) == expected, 'Path template differs')
    return expected[2:-1].decode()


def check_loader_slot(image, slot=LOADER_SLOT):
    require(image.relative.get(slot) == BODIES[0][2], 'Loader slot selects another function')
    return hex(slot)


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    for part, va, selected in CALLEES:
        name, _, number = part.partition('#')
        hits = [int(v, 16) for key, v in bound.items() if name in key and (not number or key.endswith('#' + number))]
        require(hits == [va], f'Operand {part} differs')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
    values = {int(va, 16) for va in bound.values()}
    require({TEMPLATE, LOCATION} <= values, 'Template or location operand differs')
    return {'path_suffix': check_template(image), 'location': check_location(image),
            'loader_slot': check_loader_slot(image)}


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
    first, second = (next(k for k in bound if 'load_table' in k and k.endswith(n)) for n in ('#1', '#2'))
    swapped = dict(bound, **{first: bound[second], second: bound[first]})
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)['relocation_qualified'],
        not compare(body, target, relocations[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, swapped)),
        rejected(lambda: check_template(image, expected=b'\xc0\x0f/lt_hashes.bson\0')),
        rejected(lambda: check_location(image, expected=(WHERE[0], 190, 67))),
        rejected(lambda: check_loader_slot(image, LOADER_SLOT + 8)),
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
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
