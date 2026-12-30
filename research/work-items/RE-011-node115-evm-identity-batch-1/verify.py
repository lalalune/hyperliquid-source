#!/usr/bin/env python3
"""Rebuild and compare the node #115 read precompile 0x0809 body; check its operands."""
import argparse
import hashlib
import json
import os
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
START, END = 0x38e3b40, 0x38e3ced
SYMBOL = '15l1_block_number17h'
TABLE, ROWS, ROW = 0x646e4e0, 21, 32
CONTROLS = ('flipped_byte_rejected', 'truncated_body_rejected', 'shifted_target_rejected',
            'missing_relocation_rejected', 'wrong_table_address_rejected', 'split_operand_binding_rejected')


def _strict_object_pairs_216_2234(pairs):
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


def object_function(path):
    """Return the candidate FUNC body and named relocations from one relocatable object."""
    data = path.read_bytes()
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count = struct.unpack_from('<HH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]
    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return None
    strings = body(heads[symtab][6])

    def name(at):
        return strings[at:strings.index(b'\0', at)].decode()
    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and SYMBOL in name(s[0])]
    if not hits:
        return None
    require(len(hits) == 1, 'Ambiguous candidate symbol')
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
                                    'addend': addend, 'symbol': name(symbols[info >> 32][0])})
    relocations.sort(key=lambda r: r['offset'])
    return body(index)[value:value + size], relocations


def rebuild():
    with tempfile.TemporaryDirectory(prefix='evm-batch-1-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--manifest-path', str(PACKET / 'harness/Cargo.toml')], check=True, env=env)
        found = []
        for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_1-*.o')):
            item = object_function(path)
            if item and item not in found:
                found.append(item)
        require(len(found) == 1, f'Expected one final candidate body, found {len(found)}')
        return found[0]


def operands(image, relocations):
    """Every symbol must select one target address, and distinct symbols distinct addresses."""
    bound = {}
    for r in relocations:
        field = START + r['offset']
        destination = field + struct.unpack('<i', image.read(field, 4))[0] - r['addend']
        require(bound.setdefault(r['symbol'], destination) == destination,
                f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_table(image, address=0x809):
    hits = [TABLE + i * ROW for i in range(ROWS)
            if image.read(TABLE + i * ROW, 20) == address.to_bytes(20, 'big')]
    require(len(hits) == 1, 'Precompile address is not unique in the dispatch table')
    require(image.relative.get(hits[0] + 24) == START, 'Dispatch row selects another function')
    return hex(hits[0])


def build_records(image, body, relocations):
    _, rows = eh_frame_records(image.data, image.sections)
    require([r['end'] for r in rows if r['start'] == START] == [END], 'Not one complete FDE')
    target = image.read(START, END - START)
    result = compare(body, target, relocations)
    require(result['relocation_qualified'], 'Rebuilt body differs outside relocations')
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'records': [{
            'id': 'node115-evm-l1-block-number-38e3b40',
            'label': 'HyperEVM read precompile 0x0809 L1 block number (0x38e3b40)',
            'component': 'evm', 'start': START, 'end': END,
            'source_offset': 0,
            'target_body_sha256': digest(target), 'source_body_sha256': digest(body),
            'dispatch_row': check_table(image), 'operand_targets': operands(image, relocations),
            'relocations': relocations, 'comparison': result,
        }],
    }


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, body, relocations):
    target = image.read(START, END - START)
    bad = bytes([body[0] ^ 1]) + body[1:]
    split = [dict(r) for r in relocations]
    repeated = next(r for r in split if sum(x['symbol'] == r['symbol'] for x in split) > 1)
    other = next(r for r in split if r['symbol'] != repeated['symbol'])
    other['symbol'] = repeated['symbol']
    results = (
        not compare(bad, target, relocations)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(START + 16, END - START), relocations)['relocation_qualified'],
        not compare(body, target, relocations[1:])['relocation_qualified'],
        rejected(lambda: check_table(image, 0x808)),
        rejected(lambda: operands(image, split)),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed body from source')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        body, relocations = rebuild()
        (PACKET / 'body.bin').write_bytes(body)
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, body, relocations), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    body, relocations = (PACKET / 'body.bin').read_bytes(), recorded['records'][0]['relocations']
    if args.rebuild:
        require(rebuild() == (body, relocations), 'Rebuild differs from the committed body')
    require(build_records(image, body, relocations) == recorded, 'Recorded comparison differs')
    controls(image, body, relocations)
    c = recorded['records'][0]['comparison']
    print(f'PASS {START:#x}..{END:#x}: {END - START} bytes, {c["raw_equal_bytes"]} raw-equal, '
          f'{len(relocations)} relocations, 0 other differences, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
