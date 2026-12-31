#!/usr/bin/env python3
"""Rebuild and compare the node #115 journal storage write, FDE 0x4326080."""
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

SYMBOL = '7journal7Journal6sstore17h'
BODY = ('node115-evm-journal-sstore-4326080', 'store one storage word through the EVM journal (0x4326080)',
        0x4326080, 0x4326356)
# Both are in the registered SSTORE instruction 0x4331150.
CALL_SITES = (0x433124e, 0x4331292)
# (symbol substring, target address or slot, RELATIVE value of a slot)
CALLEES = (
    ('7journal4find', 0x3ed7e80, None),
    ('Handle$LT$D$GT$4load', 0x64e6d98, 0x433bcf0),
    ('8grow_one', 0x64e68e8, 0x43bc980),
)
CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'other_entry_size_rejected',
)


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
        names, = [s for s in self.sections if s['name'] == '.dynstr']
        symbols, = [s for s in self.sections if s['name'] == '.dynsym']
        self.relative = {}
        for at in range(rows[0]['offset'], rows[0]['offset'] + rows[0]['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend
            elif info & 0xffffffff == 6:
                name = names['offset'] + struct.unpack_from('<I', data, symbols['offset'] + 24 * (info >> 32))[0]
                self.relative[slot] = data[name:data.index(b'\0', name)].decode()

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def object_function(path):
    """Return the candidate FUNC body and named relocations from one ELF object, if it has them."""
    data = path.read_bytes()
    if data[:4] != b'\x7fELF':
        return None
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]

    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return None
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))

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
                relocations.append({
                    'offset': offset - value,
                    'width': 4,
                    'kind': info & 0xffffffff,
                    'addend': addend,
                    'symbol': raw(symbols[info >> 32]),
                })
    relocations.sort(key=lambda r: r['offset'])
    return body(index)[value:value + size], relocations


def number_symbols(raw_body, relocations):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups, numbered = {}, []
    for r in relocations:
        short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', r['symbol']))
        seen = groups.setdefault(short, [])
        if r['symbol'] not in seen:
            seen.append(r['symbol'])
        numbered.append(dict(r, symbol=f'{short}#{seen.index(r["symbol"]) + 1}'))
    return raw_body, numbered


def cargo(command, *extra, capture=False, visit=None):
    with tempfile.TemporaryDirectory(prefix='evm-journal-sstore-') as tmp:
        env = dict(os.environ, RUSTFLAGS='-A warnings', CARGO_HOME=tmp + '/home',
                   CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet',
                              '--manifest-path', str(PACKET / 'harness/Cargo.toml'), *extra],
                             check=True, env=env, stdout=subprocess.PIPE if capture else None, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = [item for path in sorted(deps.glob('*.o')) if (item := object_function(path))]
        require(found and all(item == found[0] for item in found), 'Missing or ambiguous candidate body')
        return number_symbols(*found[0])
    return cargo('rustc', '--', '-Csave-temps', visit=visit)


def operands(image, relocations):
    """Every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in relocations:
        field = BODY[2] + r['offset']
        destination = field + struct.unpack('<i', image.read(field, 4))[0] - r['addend']
        require(bound.setdefault(r['symbol'], destination) == destination,
                f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    require(len(bound) == len(CALLEES), 'Unexpected operand count')
    facts = {}
    for part, place, selected in CALLEES:
        hits = [int(v, 16) for key, v in bound.items() if part in key]
        require(hits == [place], f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(place) == selected, f'Slot of {part} selects another function')
        facts[part] = hex(selected or place)
    return facts


def check_callers(image):
    """Find every direct call in `.text`."""
    text, = [s for s in image.sections if s['name'] == '.text']
    code = image.data[text['offset']:text['offset'] + text['size']]
    sites, at = [], code.find(b'\xe8')
    while at != -1 and at + 5 <= len(code):
        if text['address'] + at + 5 + struct.unpack_from('<i', code, at + 1)[0] == BODY[2]:
            sites.append(text['address'] + at)
        at = code.find(b'\xe8', at + 1)
    require(tuple(sites) == CALL_SITES, 'Direct calls differ')
    return [hex(site) for site in sites]


def build_records(image, built):
    body, relocations = built
    key, label, start, end = BODY
    _, rows = eh_frame_records(image.data, image.sections)
    require([r['end'] for r in rows if r['start'] == start] == [end], f'{key} is not one complete FDE')
    target = image.read(start, end - start)
    result = compare(body, target, relocations)
    require(result['relocation_qualified'], f'{key} differs outside relocations')
    bound = operands(image, relocations)
    return {
        'schema_version': 1,
        'packet': PACKET.name,
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'records': [{
            'id': key,
            'label': label,
            'component': 'evm',
            'start': start,
            'end': end,
            'source_offset': 0,
            'target_body_sha256': digest(target),
            'source_body_sha256': digest(body),
            'operand_targets': bound,
            'callee_facts': check_callees(image, bound),
            'call_sites': check_callers(image),
            'relocations': relocations,
            'comparison': result,
        }],
    }


def load(recorded):
    return (PACKET / 'body.bin').read_bytes(), recorded['records'][0]['relocations']


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, built):
    body, rels = built
    start, size = BODY[2], len(body)
    target = image.read(start, size)
    bound = operands(image, rels)
    split = [dict(r) for r in rels]
    split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
    # Journal entries are 0x58 bytes: `imul rcx, rbp, 0x58`.
    row = bytes.fromhex('486bcd58')
    require(body.count(row) == 1, 'Entry size differs')
    first = next(k for k in bound if '4find' in k)
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, split)),
        rejected(lambda: check_callees(image, dict(bound, **{first: '0x3ed6d80'}))),
        not compare(body.replace(row, bytes.fromhex('486bcd50')), target, rels)['relocation_qualified'],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rebuild, then write body.bin and records.json')
    ap.add_argument('--rebuild', action='store_true', help='also reproduce the committed body from source and run it')
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        built = rebuild()
        (PACKET / 'body.bin').write_bytes(built[0])
        (PACKET / 'records.json').write_text(json.dumps(build_records(image, built), indent=2) + '\n')
    recorded = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    built = load(recorded)
    if args.rebuild:
        require(rebuild() == built, 'Rebuild differs from the committed body')
        out = cargo('run', capture=True).strip()
        require(out == '320 cases agree', f'Executed cases differ: {out}')
        print(f'PASS executed source: {out} with the model')
    require(build_records(image, built) == recorded, 'Recorded comparison differs')
    controls(image, built)
    c = recorded['records'][0]['comparison']
    print(f'PASS {BODY[2]:#x}..{BODY[3]:#x}: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, '
          f'{len(built[1])} relocations, 0 other differences, {len(CONTROLS)} controls'
          + (', rebuilt' if args.rebuild else ''))


if __name__ == '__main__':
    main()
