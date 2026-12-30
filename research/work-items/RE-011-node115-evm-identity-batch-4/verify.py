#!/usr/bin/env python3
"""Rebuild and compare the node #115 ABI argument decoders and their type-check failure helpers."""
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
CRATE = '20evm_identity_batch_4'
HELPER = 'Error21type_check_fail_token17h'
# start, end, Solidity type name
DECODERS = ((0x3896ec0, 0x389701c, '10decode_u3217h', '(uint32)'),
            (0x3897020, 0x38971f5, '18decode_address_u6417h', '(address,uint64)'),
            (0x3897200, 0x389733e, '10decode_u6417h', '(uint64)'))
HELPERS = (
    (0x38977e0, 0x38978eb, '(uint64,uint8,uint64)'),
    (0x38978f0, 0x38979fb, '(address,bool,uint64)'),
    (0x3897a00, 0x3897b0b, '(address,uint64,uint64)'),
    (0x3897b10, 0x3897bf7, '(uint32)'),
    (0x3897c00, 0x3897cf9, '(address,uint64)'),
    (0x3897d00, 0x3897df9, '(uint64,address)'),
    (0x38982a0, 0x38983ab, '(uint8,uint64,uint64)'),
    (0x38983b0, 0x3898497, '(address)'),
    (0x38984a0, 0x3898599, '(address,uint16)'),
    (0x38985a0, 0x38986ab, '(address,uint64,bool)'),
    (0x38986b0, 0x38987a9, '(uint32,uint128)'),
    (0x38987b0, 0x38988a9, '(uint64,bool)'),
    (0x38988b0, 0x38989a9, '(address,uint32)'),
    (0x38989b0, 0x3898aa9, '(address,uint8)'),
    (0x3898ab0, 0x3898ba9, '(address,address)'),
    (0x3898bb0, 0x3898ccd, '(uint8,uint32,uint32,uint64)'),
    (0x3898cd0, 0x3898dc9, '(uint32,address)'),
    (0x3898dd0, 0x3898f29, '(address,address,uint32,uint32,uint64,uint64)'),
    (0x3898f30, 0x3899017, '(uint64)'),
    (0x3899020, 0x3899119, '(uint32,uint64)'),
    (0x3899120, 0x3899297, '(uint32,bool,uint64,uint64,bool,uint8,uint128)'),
)
# id, label, start, end, candidate symbol part, type name
BODIES = tuple(
    [(f'node115-dep-alloy-abi-decode-{s:x}', f'alloy-sol-types validated {t} decoder ({s:#x})', s, e, CRATE + c, t)
     for s, e, c, t in DECODERS]
    + [(f'node115-dep-alloy-type-check-fail-{s:x}', f'alloy-sol-types type-check failure {t} ({s:#x})', s, e, HELPER, t)
       for s, e, t in HELPERS]
    + [('node115-dep-const-hex-encode-4592620', 'const-hex 1.14.0 encode_inner (0x4592620)',
        0x4592620, 0x4592794, '9const_hex12encode_inner17h', None)])
OWN = {row[5]: row for row in BODIES if HELPER == row[4]}
# lea rax, [name]; mov [r14+0x10], rax; mov qword [r14+0x18], length
NAME_CODE = re.compile(rb'\x48\x8d\x05(.{4})\x49\x89\x46\x10\x49\xc7\x46\x18(.{4})', re.S)
CONSTANT = 'constant.'
ERROR_DROP, HEX_ENCODE = 0x38f9750, 0x4592620
# The (address,string) helper is not matched; it stores its name through another register.
STRING_HELPER, STRING_NAME = 0x3897e00, '(address,string)'
STRING_LEA, STRING_LENGTH = 0x389819b, 0x38981a6
DISPATCHER_TABLE, REJECT, ACTIONS = 0x79e340, 0x38c0323, 17
ACTION_DECODERS = (0x38d3400, 0x38d7f00)
PRECOMPILES, ROWS, ROW = 0x646e4e0, 21, 32
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'split_operand_binding_rejected', 'swapped_helper_rejected',
            'wrong_type_name_rejected')

def _strict_object_pairs_213_2104(pairs):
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
        if name(symbol[0]).startswith('.LCPI'):  # literal pool: the linker merges equal constants
            size = heads[symbol[3]][9]
            return CONSTANT + body(symbol[3])[symbol[4]:symbol[4] + size].hex()
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))
    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    found = {}
    for symbol in symbols:
        _, kind, _, index, value, size = symbol
        if kind & 15 != 2 or not size:
            continue
        rows = [row for row in BODIES if row[4] in name(symbol[0])]
        if not rows:
            continue
        code, relocations, typed = body(index)[value:value + size], [], None
        match = NAME_CODE.search(code)
        for i, head in enumerate(heads):
            if head[1] != 4 or head[7] != index:
                continue
            data_rows = body(i)
            for at in range(0, len(data_rows), 24):
                offset, info, addend = struct.unpack_from('<QQq', data_rows, at)
                if not value <= offset < value + size:
                    continue
                item = symbols[info >> 32]
                relocations.append({'offset': offset - value, 'width': 4, 'kind': info & 0xffffffff,
                                    'addend': addend, 'symbol': raw(item)})
                if match and offset - value == match.start() + 3:
                    at_name = item[4] + addend + 4
                    length = struct.unpack('<I', match[2])[0]
                    typed = body(item[3])[at_name:at_name + length].decode()
        relocations.sort(key=lambda r: r['offset'])
        if len(rows) > 1:
            if typed not in OWN:
                continue  # the unmatched (address,string) helper
            rows = [OWN[typed]]
        require(rows[0][0] not in found, f'Two candidate bodies for {rows[0][0]}')
        found[rows[0][0]] = (code, relocations, name(symbol[0]))
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}

    def number(symbol):
        short = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', symbol)
        short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short)).removeprefix('.text.').removeprefix('unlikely.')
        seen = groups.setdefault(short, [])
        key = symbol.removeprefix('.text.').removeprefix('unlikely.')
        if key not in seen:
            seen.append(key)
        return f'{short}#{seen.index(key) + 1}'
    numbered = []
    for code, relocations, own in bodies:
        own = number(own)
        for r in relocations:
            r['symbol'] = number(r['symbol'])
        numbered.append((code, relocations, own))
    return numbered


def rebuild():
    with tempfile.TemporaryDirectory(prefix='evm-batch-4-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_4-*.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'A candidate body is missing')
        return number_symbols([found[row[0]] for row in BODIES])


def operands(image, bodies):
    """Across all bodies, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for row, (_, _, own) in zip(BODIES, bodies, strict=True):
        require(bound.setdefault(own, row[2]) == row[2], f'{own} names two bodies')
    for row, (_, relocations, _) in zip(BODIES, bodies, strict=True):
        for r in relocations:
            field = row[2] + r['offset']
            value = struct.unpack('<i', image.read(field, 4))[0] - r['addend']
            destination = field + value
            require(bound.setdefault(r['symbol'], destination) == destination,
                    f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def calls(image, start, end):
    """Direct near-call targets in one function; byte scan, so callers filter by known targets."""
    code = image.read(start, end - start)
    return [start + m.start() + 5 + struct.unpack_from('<i', code, m.start() + 1)[0]
            for m in re.finditer(b'\xe8', code) if m.start() + 5 <= len(code)]


def type_name(image, start, end):
    code = image.read(start, end - start)
    match = NAME_CODE.search(code)
    require(match is not None, f'No type name in {start:#x}')
    at = start + match.start() + 7 + struct.unpack('<i', match[1])[0]
    return image.read(at, struct.unpack('<I', match[2])[0]).decode()


def check_names(image, expected=HELPERS):
    for start, end, name in expected:
        require(type_name(image, start, end) == name, f'{start:#x} names another type')
    lea = image.read(STRING_LEA, 7)
    size = image.read(STRING_LENGTH, 8)
    require(lea[:3] == b'\x48\x8d\x05' and size[:4] == b'\x49\xc7\x45\x18', 'String helper code differs')
    at = STRING_LEA + 7 + struct.unpack('<i', lea[3:])[0]
    require(image.read(at, struct.unpack('<I', size[4:])[0]).decode() == STRING_NAME, 'String helper name differs')


def argument_types(image, ends):
    """Argument tuple of each precompile and CoreWriter action, from the failure helper it reaches."""
    helpers = {start: name for start, _, name in HELPERS} | {STRING_HELPER: STRING_NAME}
    shared = {row[0]: row[3] for row in DECODERS}

    def reached(function):
        names = {shared.get(t) or helpers.get(t) for t in calls(image, function, ends[function])} - {None}
        require(len(names) <= 1, f'{function:#x} reaches two argument types')
        return names.pop() if names else None
    precompiles, actions = {}, {}
    for i in range(ROWS):
        row = PRECOMPILES + i * ROW
        address = int.from_bytes(image.read(row, 20), 'big')
        precompiles[f'{address:#06x}'] = reached(image.relative[row + 24])
    for i in range(ACTIONS):
        case = DISPATCHER_TABLE + struct.unpack('<i', image.read(DISPATCHER_TABLE + 4 * i, 4))[0]
        if case == REJECT:
            actions[str(i + 1)] = None
            continue
        decoder = next(t for t in calls(image, case, case + 64)
                       if ACTION_DECODERS[0] <= t < ACTION_DECODERS[1] and t in ends)
        actions[str(i + 1)] = reached(decoder)
    return {'read_precompiles': precompiles, 'core_writer_actions': actions}


def check_callees(image, bound):
    """Facts that relocation masks would otherwise hide."""
    for part, va in (('alloy_sol_types..errors..Error', ERROR_DROP), ('const_hex12encode_inner', HEX_ENCODE)):
        require([int(v, 16) for k, v in bound.items() if part in k] == [va], f'Operand {part} differs')
    for name, va in bound.items():
        if name.startswith(CONSTANT):
            want = bytes.fromhex(name[len(CONSTANT):].split('#')[0])
            require(image.read(int(va, 16), len(want)) == want, f'Literal at {va} differs')


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    ends = {r['start']: r['end'] for r in rows}
    bound = operands(image, bodies)
    check_names(image)
    check_callees(image, bound)
    records, offset = [], 0
    for (key, label, start, end, _, name), (body, relocations, own) in zip(BODIES, bodies, strict=True):
        require(ends.get(start) == end, f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        records.append({'id': key, 'label': label, 'component': 'foundation', 'dependency': 'vendored-crates',
                        'start': start, 'end': end, 'type_name': name, 'symbol': own, 'source_offset': offset,
                        'target_body_sha256': digest(target), 'source_body_sha256': digest(body),
                        'relocations': relocations, 'comparison': result})
        offset += len(body)
    return {'schema_version': 1, 'packet': PACKET.name,
            'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
            'operand_targets': bound, 'argument_types': argument_types(image, ends), 'records': records}


def load(recorded):
    data = (PACKET / 'body.bin').read_bytes()
    require(len(data) == sum(r['end'] - r['start'] for r in recorded['records']), 'body.bin length differs')
    return [(data[r['source_offset']:r['source_offset'] + r['end'] - r['start']], r['relocations'], r['symbol'])
            for r in recorded['records']]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, bodies):
    body, relocations, _ = bodies[0]
    start, size = BODIES[0][2], len(body)
    target = image.read(start, size)

    def copy():
        return [(b, [dict(r) for r in rows], own) for b, rows, own in bodies]
    split = copy()
    first = split[0][1]
    repeated = next(r for r in first if sum(x['symbol'] == r['symbol'] for x in first) > 1)
    next(r for r in first if r['symbol'] != repeated['symbol'])['symbol'] = repeated['symbol']
    # Two 249-byte helpers have equal code outside relocations; only their bindings tell them apart.
    at = {row[5]: i for i, row in enumerate(BODIES) if row[4] == HELPER}
    a, b = at['(address,uint64)'], at['(uint64,address)']
    swapped = copy()
    swapped[a], swapped[b] = swapped[b], swapped[a]
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)['relocation_qualified'],
        not compare(body, target, relocations[1:])['relocation_qualified'],
        rejected(lambda: operands(image, split)),
        rejected(lambda: operands(image, swapped)),
        rejected(lambda: check_names(image, ((0x3897c00, 0x3897cf9, '(uint64,address)'),))),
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
        (PACKET / 'body.bin').write_bytes(b''.join(b for b, _, _ in bodies))
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, bodies), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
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
