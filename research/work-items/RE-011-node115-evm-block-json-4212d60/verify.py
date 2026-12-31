#!/usr/bin/env python3
"""Rebuild and compare the second node #115 JSON reader of an EVM block, FDE 0x4212d60."""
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
sys.path.insert(0, str(PACKET))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from prepare import prepare  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# (id, label, start, end, symbol_substring)
BODIES = (
    ('node115-evm-block-json-4212d60',
     'StrRead JSON EvmBlock, second copy (0x4212d60)',
     0x4212d60, 0x421315c, r'4nodes_1__NtB5_8EvmBlock.*11deserializeQINt.*10serde_json2de12Deserializer.*7StrRead'),
)

# (symbol substring, target address or slot, RELATIVE value when it is a slot)
CALLEES = (
    ('10peek_error', 0x3ef1a90, None),
    ('7StrReadE5error', 0x3ef3450, None),
    ('17UnitVariantAccess', 0x3fb8550, None),
    ('13VariantAccess', 0x3f80920, None),
    ('12invalid_type', 0x64e0900, 0x5c54bd0),
    ('18deserialize_struct', 0x4070c00, None),
    ('8try_from', 0x64e25a8, 0x41d5d90),
    ('6custom', 0x46f3570, None),
    ('drop_in_placeNtNtNtC_14alt_evm_decode4node10block_wire', 0x4232520, None),
    ('drop_in_placeNtNtC_10serde_json5error5Error', 0x42327b0, None),
    ('memcpy', 0x64df508, 'memcpy'),
    ('24panic_const_add_overflow', 0x64df520, 0x1681da0),
    ('24panic_const_sub_overflow', 0x64df848, 0x1681e40),
    ('panic_in_cleanup', 0x64df4c0, 0x1680cab),
    ('_Unwind_Resume', 0x63f0a50, None),
    ('literal', 0x647dd78, None),
    ('literal', 0x647b348, None),
    ('literal', 0x7d3571, None),
    ('literal', 0x648d998, None),
    ('literal', 0x6484240, None),
    ('literal', 0x6484f40, None),
)

JSON = b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/'
# (address of a pointer and length pair, text, line and column when it is a panic location)
TEXTS = (
    (0x647dd78, b'newtype variant', None),
    (0x648d998, b'header', None),
    (0x648d9a8, b'body', None),
    (0x6484240, JSON + b'read.rs', (570, 9)),
    (0x6484f40, JSON + b'de.rs', (1882, 17)),
)

CONTROLS = (
    'flipped_byte_rejected',
    'truncated_body_rejected',
    'shifted_target_rejected',
    'missing_relocation_rejected',
    'split_operand_binding_rejected',
    'wrong_callee_rejected',
    'other_error_tag_rejected',
    'wrong_text_rejected',
)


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
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and re.search(row[4], name(s[0]))]
        if not hits:
            continue
        copies = []
        for _, _, _, index, value, size in hits:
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
            copies.append((body(index)[value:value + size], relocations))
        require(all(c == copies[0] for c in copies), f'Unequal copies of {row[4]}')
        found[row[0]] = copies[0]
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    out = []
    for raw_body, relocations in bodies:
        new_rels = []
        for r in relocations:
            rc = dict(r)
            # Crate disambiguators and hashes depend on the build path.
            short = re.sub(r'.*anon\.[0-9a-f]{32}\.\d+(\.llvm\.\d+)?$', 'literal', rc['symbol'])
            short = re.sub(r'Cs[0-9A-Za-z]+_', 'C_', short)
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if rc['symbol'] not in seen:
                seen.append(rc['symbol'])
            rc['symbol'] = f'{short}#{seen.index(rc["symbol"]) + 1}'
            new_rels.append(rc)
        out.append((raw_body, new_rels))
    return out


def cargo(command, *extra, visit=None):
    with tempfile.TemporaryDirectory(prefix='evm-block-json-') as tmp:
        prepare(Path(tmp) / 'src')
        vendor = ROOT / 'src/global-constants/vendor/serde_json-1.0.152'
        flags = ('-A warnings -C symbol-mangling-version=v0 '
                 f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json')
        env = dict(os.environ, RUSTFLAGS=flags, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/out')
        run = subprocess.run(['cargo', '+1.95.0', command, '--release', '--offline', '--locked', '--quiet', '-j', '6',
                              '--manifest-path', tmp + '/src/Cargo.toml', *extra],
                             check=True, env=env, stdout=None if visit else subprocess.PIPE, text=True)
        return visit(Path(tmp) / 'out/release/deps') if visit else run.stdout


def rebuild():
    def visit(deps):
        found = {}
        for path in sorted(deps.glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o')):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f'Two different candidate bodies for {key}')
        require(set(found) == {row[0] for row in BODIES}, 'Missing candidate body')
        return number_symbols([found[row[0]] for row in BODIES])
    # The linker is a no-op: only objects are compared.
    return cargo('rustc', '-p', 'alt_evm_decode_bin', '--', '-Csave-temps', '-Clinker=true', visit=visit)


def operands(image, bodies):
    """Across all bodies, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for row, (_, relocations) in zip(BODIES, bodies, strict=True):
        for r in relocations:
            field = row[2] + r['offset']
            value = struct.unpack('<i', image.read(field, 4))[0] - r['addend']
            destination = field + value
            require(bound.setdefault(r['symbol'], destination) == destination,
                    f'{r["symbol"]} selects two target addresses')
    require(len(set(bound.values())) == len(bound), 'Two symbols select one target address')
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, bound):
    """Check target facts that relocation masks would otherwise hide."""
    require(len(bound) == len(CALLEES), 'Unexpected operand count')
    facts = {}
    for part, va, selected in CALLEES:
        hits = sorted(int(v, 16) for key, v in bound.items() if part in key)
        want = sorted(v for name, v, _ in CALLEES if name == part)
        require(hits == want, f'Operand {part} differs: {[hex(h) for h in hits]}')
        require(selected is None or image.relative.get(va) == selected, f'Slot of {part} selects another function')
        facts[f'{part} {va:#x}'] = selected if isinstance(selected, str) else hex(va if selected is None else selected)
    return facts


def check_texts(image, texts=TEXTS):
    for va, text, place in texts:
        at, size = image.relative.get(va), struct.unpack('<Q', image.read(va + 8, 8))[0]
        require(size == len(text) and image.read(at, size) == text, f'Text at {va:#x} differs')
        require(place is None or struct.unpack('<II', image.read(va + 16, 8)) == place, f'Location {va:#x} differs')
    require(image.read(0x7d3571, 15) == b'SealedBlockWire', 'Struct name differs')


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    bound = operands(image, bodies)
    check_texts(image)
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
    body, rels = bodies[0]
    start, size = BODIES[0][2], len(body)
    target = image.read(start, size)
    bound = operands(image, bodies)
    split = [dict(r) for r in rels]
    split[0]['symbol'] = next(r['symbol'] for r in rels if r['symbol'] != rels[0]['symbol'])
    # `mov qword ptr [rbx], 2`: the tag of an error result.
    tag = bytes.fromhex('48c70302000000')
    require(body.count(tag) == 1, 'Error tag differs')
    other = body.replace(tag, tag[:3] + b'\x03' + tag[4:])
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, rels)['relocation_qualified'],
        rejected(lambda: compare(body[:-1], target, rels)),
        not compare(body, image.read(start + 16, size), rels)['relocation_qualified'],
        not compare(body, target, rels[1:])['relocation_qualified'],
        rejected(lambda: operands(image, [(body, split)])),
        rejected(lambda: check_callees(image, dict(bound, **{next(k for k in bound if '8try_from' in k): '0x64e25b0'}))),
        not compare(other, target, rels)['relocation_qualified'],
        rejected(lambda: check_texts(image, ((0x648d998, b'number', None),))),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f'Control failed: {name}')


def check_behavior():
    text = cargo('test', '-p', 'alt_evm_decode', '--test', 'block_json')
    require('test result: ok. 3 passed; 0 failed' in text, 'Executed checks failed')
    return 3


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
        print(f'PASS {check_behavior()} executed tests of the block reader pass')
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
