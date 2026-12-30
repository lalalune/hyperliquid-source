#!/usr/bin/env python3
"""Rebuild and compare the node #115 deposit log decoders."""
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
# id, label, start, end, symbol. Both symbols differ only in their hash, so the size selects one.
SYMBOL = '8SolEvent23decode_raw_log_validate17h'
BODIES = (
    ('node115-dep-alloy-decode-log-3897340',
     'alloy-sol-types validated Transfer(address,address,uint256) log decoder (0x3897340)',
     0x3897340, 0x3897558, SYMBOL),
    ('node115-dep-alloy-decode-log-3897560',
     'alloy-sol-types validated Received(address,uint256) log decoder (0x3897560)',
     0x3897560, 0x389775e, SYMBOL),
)
TPOFF32 = 23
TRANSFER = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
RECEIVED = '88a5966d370b9919b20f3e2c13ff65706f196a4e32cc2c12bf57088f88525874'
# Body, offset of the first operand that selects the data, target address, expected bytes.
DATA = (
    (0, 0x59, 0x4513a0, bytes.fromhex(TRANSFER[32:])),
    (0, 0x61, 0x455210, bytes.fromhex(TRANSFER[:32])),
    (0, 0xcc, 0x79ebef, b'topic list length mismatch'),
    (0, 0x1e8, 0x4581e0, bytes.fromhex(TRANSFER)),
    (0, 0x203, 0x7a0bc4, b'Transfer(address,address,uint256)'),
    (1, 0x59, 0x455520, bytes.fromhex(RECEIVED[32:])),
    (1, 0x61, 0x456bd0, bytes.fromhex(RECEIVED[:32])),
    (1, 0xcc, 0x79ebef, b'topic list length mismatch'),
    (1, 0x1ce, 0x457880, bytes.fromhex(RECEIVED)),
    (1, 0x1e9, 0x7a0bab, b'Received(address,uint256)'),
)
ERROR_DROP = 0x38f9750
# The only function that calls the decoders, and its call sites.
CALLER, CALLS = (0x42100c0, 0x42106a0), ((0x42104be, 0x3897340), (0x4210124, 0x3897560))
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'split_operand_binding_rejected', 'swapped_bodies_rejected',
            'wrong_signature_rejected', 'wrong_call_rejected')


def _strict_object_pairs_215_2204(pairs):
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
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and row[4] in name(s[0])
                and s[5] == row[3] - row[2]]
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
    with tempfile.TemporaryDirectory(prefix='evm-batch-7-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps -A warnings', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_7-*.o')):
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


def check_data(image, bodies, rows=DATA):
    """Check the constants that relocation masks would otherwise hide."""
    for body, offset, va, expected in rows:
        relocation = next(r for r in bodies[body][1] if r['offset'] == offset)
        field = BODIES[body][2] + offset
        selected = field + struct.unpack('<i', image.read(field, 4))[0] - relocation['addend']
        require(selected == va and image.read(va, len(expected)) == expected, f'Data at {field:#x} differs')


def check_calls(image, calls=CALLS):
    for at, callee in calls:
        code = image.read(at, 5)
        require(CALLER[0] <= at < CALLER[1] and code[0] == 0xe8, f'{at:#x} is not a direct call in the caller')
        require(at + 5 + struct.unpack('<i', code[1:])[0] == callee, f'Callee at {at:#x} differs')


def check_callees(image, bodies, bound):
    drops = [int(va, 16) for key, va in bound.items() if 'drop_in_place' in key]
    require(drops == [ERROR_DROP], 'The error drop differs')
    check_data(image, bodies)
    check_calls(image)
    return {'caller': hex(CALLER[0]), 'calls': {hex(at): hex(callee) for at, callee in CALLS}}


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    records, offset = [], 0
    for (key, label, start, end, _), (body, relocations) in zip(BODIES, bodies, strict=True):
        require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result['relocation_qualified'], f'{key} differs outside relocations')
        records.append({'id': key, 'label': label, 'component': 'foundation', 'start': start, 'end': end,
                        'source_offset': offset, 'target_body_sha256': digest(target),
                        'source_body_sha256': digest(body), 'relocations': relocations, 'comparison': result})
        offset += len(body)
    return {'schema_version': 1, 'packet': PACKET.name,
            'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
            'operand_targets': bound, 'callee_facts': check_callees(image, bodies, bound), 'records': records}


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
    wrong = [(0, 0x59, 0x4513a0, bytes.fromhex(RECEIVED[32:]))]
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)['relocation_qualified'],
        not compare(body, target, relocations[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split), bodies[1]])),
        rejected(lambda: build_records(image, bodies[::-1])),
        rejected(lambda: check_data(image, bodies, wrong)),
        rejected(lambda: check_calls(image, ((0x42104be, 0x3897560),))),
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
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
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
