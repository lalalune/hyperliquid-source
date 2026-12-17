#!/usr/bin/env python3
'''Localize node 115 (uint32) decoder 0x3896ec0 to the tuple sequence-validate form, one sret move short.'''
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

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3896ec0, 0x389701c
# The failure helper 0x3897b10 stores the expected type name, then its length.
HELPER_LEA, HELPER_NAME = 0x3897b8c, b'(uint32)'
# Read callbacks that call the decoder (direct E8 calls in 0x38df640..0x38e9500).
CALL_RANGE = (0x38df640, 0x38e9500)
CALLERS = (0x38e0171, 0x38e2410, 0x38e365f, 0x38e50e3, 0x38e6db7, 0x38e7765, 0x38e821b, 0x38e8eb5, 0x38e9450)
SRET_MOVE = bytes.fromhex('4889d8')  # mov rax,rbx
CRATE = '20evm_identity_batch_3'
SYMBOLS = {'tuple': CRATE + '11asset_input12decode_asset17h', 'control': CRATE + '14control_uint3217h'}
CONFIGS = {'cgu5': ['-Ccodegen-units=5'], 'default': []}
BUILDS = PACKET / 'builds.json'
# Callees the relocations must select in the target (Error drop glue is fixed by the Received decoder packet).
BINDINGS = {'drop_in_place': 0x38f9750, 'type_check_fail_token': 0x3897b10}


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

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def helper_name(image):
    code = image.read(HELPER_LEA, 19)
    require(code[:3] == b'\x48\x8d\x05' and code[7:15] == b'\x49\x89\x46\x10\x49\xc7\x46\x18',
            'Type-check helper code differs')
    at = HELPER_LEA + 7 + struct.unpack('<i', code[3:7])[0]
    name = image.read(at, struct.unpack('<I', code[15:19])[0])
    require(name == HELPER_NAME, f'Helper type name is {name!r}')
    return name.decode()


def call_sites(image):
    lo, hi = CALL_RANGE
    code = image.read(lo, hi - lo)
    hits = []
    for at in range(len(code) - 4):
        if code[at] == 0xe8 and lo + at + 5 + struct.unpack_from('<i', code, at + 1)[0] == START:
            hits.append(lo + at)
    return tuple(hits)


def object_function(path, needle):
    data = path.read_bytes()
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
    hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and needle in name(s[0])]
    if not hits:
        return None
    require(len(hits) == 1, f'Ambiguous symbol {needle}')
    _, _, _, index, value, size = hits[0]
    relocations = []
    for i, head in enumerate(heads):
        if head[1] != 4 or head[7] != index:
            continue
        rows = body(i)
        for at in range(0, len(rows), 24):
            offset, info, addend = struct.unpack_from('<QQq', rows, at)
            if value <= offset < value + size:
                symbol = re.sub(r'17h[0-9a-f]{16}E', 'E', raw(symbols[info >> 32]))
                symbol = re.sub(r'\.llvm\.\d+$', '', re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', symbol))
                relocations.append({'offset': offset - value, 'width': 4, 'kind': info & 0xffffffff,
                                    'addend': addend, 'symbol': symbol})
    relocations.sort(key=lambda r: r['offset'])
    return {'hex': body(index)[value:value + size].hex(), 'relocations': relocations}


def rebuild():
    out = {}
    for config, flags in CONFIGS.items():
        with tempfile.TemporaryDirectory(prefix='evm-u32-') as tmp:
            env = dict(os.environ, CARGO_TARGET_DIR=tmp)
            subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet',
                            '--manifest-path', str(PACKET / 'harness/Cargo.toml'), '--bin', 'evm_identity_batch_3',
                            '--', '-Csave-temps', *flags], check=True, env=env)
            found = {}
            for path in sorted((Path(tmp) / 'release/deps').glob('evm_identity_batch_3-*.o')):
                for key, needle in SYMBOLS.items():
                    item = object_function(path, needle)
                    if item:
                        require(found.setdefault(key, item) == item, f'Two bodies for {key}')
            require(set(found) == set(SYMBOLS), f'Missing bodies in {config}')
            out[config] = found
    return out


def matches(body, target, relocations):
    try:
        return compare(body, target, relocations)['relocation_qualified']
    except ValueError:
        return False


def without_sret_move(item, target):
    '''Cuts where deleting one mov rax,rbx leaves the body equal to the target.

    Outside relocation fields, the only allowed differences are rel8 displacements of short
    branches (Jcc rel8 or JMP rel8) whose span crosses the cut, each exactly 3 shorter in the target.
    Returns (offset, adjusted branch offsets) pairs.
    '''
    body = bytes.fromhex(item['hex'])
    found = []
    for at in range(len(body) - 2):
        if body[at:at + 3] != SRET_MOVE:
            continue
        cut = body[:at] + body[at + 3:]
        if len(cut) != len(target):
            continue
        shifted = [dict(r, offset=r['offset'] - 3 if r['offset'] > at else r['offset']) for r in item['relocations']]
        report = compare(cut, target, shifted)
        adjusted = []
        for o in report['non_relocation_difference_offsets']:
            opcode = cut[o - 1] if o else None
            if opcode is None or not (0x70 <= opcode <= 0x7f or opcode == 0xeb) or target[o - 1] != opcode:
                break
            built = int.from_bytes(cut[o:o + 1], 'little', signed=True)
            want = int.from_bytes(target[o:o + 1], 'little', signed=True)
            dest = o + 1 + want
            crosses = (o < at < dest + 1) if want > 0 else (dest <= at <= o)
            if want != (built - 3 if want > 0 else built + 3) or not crosses:
                break
            adjusted.append(o)
        else:
            found.append([at, adjusted])
    return found


def bindings(item, target, cut=None):
    '''Resolve each PC-relative relocation against the target bytes; check named callees.'''
    out = []
    for r in item['relocations']:
        offset = r['offset'] - 3 if cut is not None and r['offset'] > cut else r['offset']
        value = START + offset + struct.unpack_from('<i', target, offset)[0] - r['addend']
        for key, want in BINDINGS.items():
            if key in r['symbol']:
                require(value == want, f'{key} binds {value:#x} not {want:#x}')
        out.append(hex(value))
    return out


def facts(image, builds):
    target = image.read(START, END - START)
    out = {'target': {'start': hex(START), 'size': len(target)}, 'helper_type_name': helper_name(image)}
    sites = call_sites(image)
    require(sites == CALLERS, 'Call sites differ')
    out['call_sites'] = [hex(s) for s in sites]
    for config in CONFIGS:
        row = {}
        for key in SYMBOLS:
            item = builds[config][key]
            body = bytes.fromhex(item['hex'])
            row[key] = {'size': len(body), 'matches': len(body) == len(target) and matches(body, target, item['relocations'])}
            if key == 'tuple' and len(body) == len(target) + 3:
                cuts = without_sret_move(item, target)
                row[key]['matches_without_sret_move_at'] = cuts
                if cuts:
                    row[key]['bindings'] = bindings(item, target, cuts[0][0])
            elif row[key]['matches']:
                row[key]['bindings'] = bindings(item, target)
        out[config] = row
    require(out['cgu5']['control']['matches'] and out['default']['control']['matches'], 'Control decoder differs')
    require(not out['cgu5']['tuple']['matches'] and out['cgu5']['tuple'].get('matches_without_sret_move_at'),
            'Tuple decoder is not one sret move from the target')
    require(out['default']['tuple']['size'] != len(target), 'Default tuple build unexpectedly fits')
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true', help='rebuild the harness and compare with builds.json')
    parser.add_argument('--write', action='store_true', help='with --rebuild, rewrite builds.json')
    args = parser.parse_args()
    image = Image(TARGET.read_bytes())
    builds = json.loads(BUILDS.read_text())
    if args.rebuild:
        fresh = rebuild()
        if args.write:
            BUILDS.write_text(json.dumps(fresh, indent=1, sort_keys=True) + '\n')
            builds = fresh
        require(fresh == builds, 'Rebuilt bodies differ from builds.json')
        print('rebuild: identical to builds.json')
    print(json.dumps(facts(image, builds), indent=1, sort_keys=True))


if __name__ == '__main__':
    main()
