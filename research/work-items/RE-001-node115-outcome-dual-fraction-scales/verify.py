#!/usr/bin/env python3
"""Authenticate node115 outcome-dual-fraction-scales; static reads only, no capture execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BODIES = {'settlement': (62860256, 62866478, 19145808, '58013bd2692cb991c304329593a6fcd591822a86f53a23a51875870b44fbe174')}
SLOTS = {105342536: 4423117, 105807664: 71941456, 105813472: 71024720, 105411680: 4413712, 105795240: 72502848, 105772192: 104193584, 105806536: 71023600, 105343192: 4402031, 105773104: 23596048, 105462576: 4496553, 105772576: 23596223, 105772224: 23596203, 105806496: 62860256}
SUPPORT = {}
LITERALS = {'source_0x437dcd': (4423117, b'l1/src/spot_clearinghouse/impl_outcome.rs'), 'location_0x6476648': (105342544, b')\x00\x00\x00\x00\x00\x00\x00+\x02\x00\x00*\x00\x00\x00'), 'source_0x435910': (4413712, b'l1/src/qtys/mod.rs'), 'location_0x6487460': (105411688, b'\x12\x00\x00\x00\x00\x00\x00\x00C\x03\x00\x00\x01\x00\x00\x00'), 'source_0x432b6f': (4402031, b'l1/src/spot_meta.rs'), 'location_0x64768d8': (105343200, b'\x13\x00\x00\x00\x00\x00\x00\x00w\x00\x00\x00!\x00\x00\x00'), 'source_0x449ca9': (4496553, b'/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs'), 'location_0x6493b30': (105462584, b'9\x00\x00\x00\x00\x00\x00\x00\xfa\x02\x00\x00\x1a\x00\x00\x00'), 'thousand': (4561504, b'\x00\x00\x00\x00\x00@\x8f@'), 'hundred_million': (4558032, b'\x00\x00\x00\x00\x84\xd7\x97A'), 'two_pow64': (4558992, b'\x00\x00\x00\x00\x00\x00\xf0C'), 'two_pow63': (4559712, b'\x00\x00\x00\x00\x00\x00\xe0C'), 'largest_float_below_two_pow64': (4558168, b'\xff\xff\xff\xff\xff\xff\xefC')}
IMPORTS = {105772296: (7, 'memcpy'), 105773904: (12, 'memcmp')}
INCOMING = {'settlement': [105806496]}
# Image/export helpers adapted from MIT-authored packets #2111, #2141, #2154 and #2184/#2200.
# All target spans, constants and semantic deductions below are newly measured.
def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.data = bytes(data) if type(data) is bytearray else data
        self.sections = sections(self.data)
        names = [s['name'] for s in self.sections]
        require(len(names) == len(set(names)), 'duplicate section names')

    def off(self, va, size=1):
        matches = [s for s in self.sections if s['type'] != 8 and
                   s['address'] <= va and va + size <= s['address'] + s['size']]
        require(len(matches) == 1, 'ambiguous or unbacked VA')
        return matches[0]['offset'] + va - matches[0]['address']

    def get(self, va, size):
        offset = self.off(va, size)
        raw = self.data[offset:offset + size]
        require(len(raw) == size, 'truncated VA bytes')
        return raw

    def relocs(self):
        sec, = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(sec['size'] % 24 == 0, 'partial RELA record')
        result = {}
        for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', self.data, off)
            require(slot not in result, 'duplicate relocation slot')
            result[slot] = (info, addend, off)
        return result


def export_rows(image, name, start, end):
    """Require byte-complete independent exports with equal instruction starts."""
    providers = []
    for provider in ('gnu', 'llvm'):
        cursor, rows = start, []
        for line in (PACKET / f'{name}.{provider}.txt').read_text().splitlines():
            match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
            if not match:
                continue
            va, raw, asm = int(match[1], 16), bytes.fromhex(match[2]), match[3].strip()
            require(va == cursor and va + len(raw) <= end, 'export range: ' + name)
            require(image.get(va, len(raw)) == raw, 'export bytes: ' + name)
            if asm:
                # LLVM 18 prints LOCK as a separate one-byte pseudo-instruction.
                # Join only a literal F0/lock row to its immediately adjacent opcode.
                if rows and rows[-1][1] == b'\xf0' and rows[-1][2] == 'lock':
                    prefix_va, prefix, _ = rows.pop()
                    require(prefix_va + 1 == va, 'noncontiguous LOCK prefix')
                    rows.append((prefix_va, prefix + raw, 'lock ' + asm))
                else:
                    rows.append((va, raw, asm))
            else:
                require(bool(rows), 'orphan export continuation')
                a, previous, text = rows[-1]
                rows[-1] = (a, previous + raw, text)
            cursor += len(raw)
        require(cursor == end, 'incomplete export: ' + name)
        providers.append(rows)
    require([(a, b) for a, b, _ in providers[0]] == [(a, b) for a, b, _ in providers[1]],
            'independent decoder boundaries differ: ' + name)
    return providers[0]


def call_candidates(image, target, prefix):
    text, = [s for s in image.sections if s['name'] == '.text']
    raw = image.data[text['offset']:text['offset'] + text['size']]
    pos, found = 0, []
    while True:
        pos = raw.find(prefix, pos)
        if pos < 0 or pos + len(prefix) + 4 > len(raw):
            return found
        va = text['address'] + pos
        to = va + len(prefix) + 4 + struct.unpack_from('<i', raw, pos + len(prefix))[0]
        if to == target:
            found.append(va)
        pos += 1


def dynamic_symbol(image, info):
    sym, = [s for s in image.sections if s['name'] == '.dynsym']
    strings, = [s for s in image.sections if s['name'] == '.dynstr']
    index = info >> 32
    require((index + 1) * 24 <= sym['size'], 'dynamic symbol index')
    off = sym['offset'] + index * 24
    name, flags, other, shndx, value, size = struct.unpack_from('<IBBHQQ', image.data, off)
    require(name < strings['size'], 'dynamic string index')
    start = strings['offset'] + name
    end = image.data.find(b'\0', start, strings['offset'] + strings['size'])
    require(end >= start, 'unterminated dynamic symbol')
    return {'name': image.data[start:end].decode('ascii'), 'symbol_index': index,
            'symbol_file_offset': hex(off), 'name_file_offset': hex(start),
            'info': flags, 'other': other, 'section_index': shndx,
            'value': hex(value), 'size': size}



def incoming(image, fdes):
    """Qualified .text encoded-form census; not arbitrary dynamic dispatch."""
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cache, result, bindings = {}, [], []
    for name in INCOMING:
        target = BODIES[name][0]
        slots = [s for s, (info, value, _) in image.relocs().items() if info == 8 and value == target]
        expected = INCOMING[name]
        require(slots == expected, 'incoming RELATIVE census: ' + name)
        bindings.append({'role': name, 'target': hex(target), 'slots': [hex(s) for s in slots]})
        forms = [(target, b'\xe8')] + [(s, pre) for s in slots for pre in (b'\xff\x15', b'\xff\x25')]
        for address, prefix in forms:
            for site in call_candidates(image, address, prefix):
                owners = [f for f in fdes if f['start'] <= site < f['end']]
                require(len(owners) == 1, 'incoming FDE ownership')
                f, = owners
                if f['start'] not in cache:
                    raw = image.get(f['start'], f['end'] - f['start'])
                    rows = list(decoder.disasm_lite(raw, f['start']))
                    require(sum(row[1] for row in rows) == len(raw), 'incoming complete decode')
                    cache[f['start']] = {row[0]: row for row in rows}
                row = cache[f['start']].get(site)
                require(row and row[1] == len(prefix) + 4 and row[2] in ('call', 'jmp'), 'incoming instruction boundary')
                result.append({'role': name, 'site': hex(site), 'target_or_slot': hex(address),
                               'instruction': row[2] + ' ' + row[3], 'bytes': image.get(site, row[1]).hex(), 'owner': f})
    return {'qualified_candidates': result, 'relative_bindings': bindings,
            'limits': 'Only E8 and RIP-relative FF15/FF25 forms in .text; no arbitrary register/vtable caller or runtime-reachability claim.'}


def observe(data, *, body_hashes=True, exports=True):
    image = Image(data)
    _, fdes = eh_frame_records(image.data, image.sections)
    relocs = image.relocs()
    bodies, boundaries, ends = [], set(), set()
    for name, (start, end, fde_va, digest) in BODIES.items():
        fs = [f for f in fdes if f['start'] == start]
        require(len(fs) == 1 and fs[0]['end'] == end and fs[0]['fde'] == fde_va,
                'FDE binding: ' + name)
        raw = image.get(start, end - start)
        if body_hashes:
            require(sha(raw) == digest, 'body digest: ' + name)
        row = {'role': name, 'start': hex(start), 'end': hex(end), 'bytes': len(raw),
               'sha256': sha(raw), 'file_offset': hex(image.off(start)), 'enclosing_fde': fs[0]}
        if exports:
            decoded = export_rows(image, name, start, end)
            starts = {a for a, _, _ in decoded}
            boundaries.update(starts)
            ends.update(a + len(b) for a, b, _ in decoded)
            row['instructions'], row['calls_and_tail_jumps'], row['returns'] = len(decoded), [], []
            row['scope'] = 'Internal outcome settlement independently scales the original f64 by 1000 and 100000000, normalizes nonfinite products to zero, clamps/saturates each u64 conversion, tests only the first quantized value<=1000, andforms distinct complements. Paired lookup status, equal reference andtag-one prerequisites are retained. Outer action admission, lookup internals and downstream accounting remain outside this claim.'
            for va, raw, asm in decoded:
                branch = re.match(r'j\w+\s+([0-9a-f]+)\s', asm)
                if branch:
                    require(int(branch[1], 16) in starts or asm.startswith('jmp'), 'conditional branch outside decoded FDE')
                if asm == 'ret':
                    row['returns'].append(hex(va))
                if not re.match(r'call\s', asm) and raw[:2] != b'\xff\x25':
                    continue
                call = {'site': hex(va), 'bytes': raw.hex(), 'disassembly': asm}
                if raw[:1] == b'\xe8':
                    to = va + 5 + struct.unpack_from('<i', raw, 1)[0]
                    call['direct_target'] = hex(to)
                    call['target_fde'] = next((f for f in fdes if f['start'] == to), None)
                elif raw[:2] in (b'\xff\x15', b'\xff\x25'):
                    slot = va + 6 + struct.unpack_from('<i', raw, 2)[0]
                    require(slot in relocs, 'unbound call slot')
                    info, target, off = relocs[slot]
                    call.update(slot=hex(slot), relocation_info=hex(info), addend=hex(target),
                                relocation_file_offset=hex(off))
                    if info & 0xffffffff != 8:
                        call['symbol'] = dynamic_symbol(image, info)
                else:
                    call['qualification'] = 'Register-indirect call; concrete target remains unresolved'
                row['calls_and_tail_jumps'].append(call)
        bodies.append(row)
    obligations = json.loads((PACKET / 'obligations.json').read_text())
    for name, r in obligations.items():
        start, end, raw = int(r['va'], 16), int(r['end'], 16), bytes.fromhex(r['bytes'])
        require(len(raw) == end - start and image.get(start, len(raw)) == raw,
                'instruction obligation: ' + name)
        if exports:
            require(start in boundaries and end in ends, 'instruction span boundary: ' + name)
    bindings = []
    for slot, target in SLOTS.items():
        require(relocs.get(slot, ())[:2] == (8, target), 'RELATIVE binding: ' + hex(slot))
        bindings.append({'slot': hex(slot), 'target': hex(target),
                         'relocation_file_offset': hex(relocs[slot][2])})
    imports = []
    for slot, (index, name) in IMPORTS.items():
        require(relocs.get(slot, ())[:2] == ((index << 32) | 6, 0), 'GLOB_DAT binding: ' + name)
        symbol = dynamic_symbol(image, relocs[slot][0])
        require(symbol['name'] == name and symbol['info'] == 18 and symbol['other'] == 0 and
                symbol['section_index'] == 0 and symbol['value'] == '0x0' and symbol['size'] == 0,
                'undefined dynamic function: ' + name)
        imports.append({'slot': hex(slot), 'relocation_info': hex(relocs[slot][0]), 'symbol': symbol})
    literals = []
    for name, (va, expected) in LITERALS.items():
        require(image.get(va, len(expected)) == expected, 'literal binding: ' + name)
        literals.append({'role': name, 'va': hex(va), 'file_offset': hex(image.off(va)),
                         'bytes': expected.hex(), 'length': len(expected)})
    if exports:
        frame, = [s for s in image.sections if s['name'] == '.eh_frame']
        headers = re.findall(r'^([0-9a-f]+) .*FDE cie=([0-9a-f]+) pc=([0-9a-f]+)\.\.([0-9a-f]+)$',
                             (PACKET / 'fdes.readelf.txt').read_text(), re.MULTILINE)
        actual = sorted(tuple(int(x, 16) for x in row) for row in headers)
        expected = sorted((r['enclosing_fde']['fde'] - frame['address'],
                           r['enclosing_fde']['cie'] - frame['address'],
                           int(r['start'], 16), int(r['end'], 16)) for r in bodies)
        require(actual == expected, 'independent readelf FDE headers')
    return {'schema': 1, 'target_sha256': sha(image.data), 'coordinates': 'ELF VA; exclusive ends',
            'bodies': bodies, 'measured_bytes': sum(r['bytes'] for r in bodies),
            'obligations': len(obligations), 'relative_bindings': bindings,
            'literals': literals, 'dynamic_imports': imports,
            'incoming': incoming(image, fdes) if exports else None,
            'captured_code_executed_or_emulated': False}


def build(data):
    require(len(data) == 105896032 and sha(data) == DIGEST, 'wrong node115 SHA-256 or size')
    require(type(data) is bytes, 'authenticated node115 input must be immutable bytes')
    return observe(data)


def controls(data):
    image, offsets = Image(data), []
    relocs = image.relocs()
    for name, r in json.loads((PACKET / 'obligations.json').read_text()).items():
        offsets.append((image.off(int(r['end'], 16) - 1), 'instruction ' + name))
    offsets += [(relocs[s][2] + 16, 'relative ' + hex(s)) for s in SLOTS]
    offsets += [(image.off(a), 'literal ' + name) for name, (a, _) in LITERALS.items()]
    offsets += [(image.off(b[2]) + 12, 'FDE range ' + name) for name, b in BODIES.items()]
    for slot, (index, name) in IMPORTS.items():
        symbol = dynamic_symbol(image, relocs[slot][0])
        offsets += [(relocs[slot][2] + 8, 'import relocation kind ' + name),
                    (relocs[slot][2] + 12, 'import symbol index ' + name),
                    (int(symbol['symbol_file_offset'], 16), 'import symbol name offset ' + name),
                    (int(symbol['name_file_offset'], 16), 'import symbol text ' + name)]
    result = []
    for off, label in offsets:
        changed = bytearray(data)
        changed[off] ^= 1
        try:
            observe(changed, body_hashes=False, exports=False)
        except ValueError as error:
            result.append({'control': label, 'file_offset': hex(off), 'rejection': str(error)})
        else:
            raise ValueError('corruption survived: ' + label)
    return {'whole_image_body_and_export_guards_bypassed': True, 'rejected': result, 'survived': []}


def encoded(value):
    return json.dumps(value, indent=2, sort_keys=True) + '\n'


EXPECTED_OBLIGATIONS_EXACT = {'both-token-tag-one-before-second-scale': {'bytes': '498b5618498b753848897424604839f20f830e150000498b7d304869f25801000048897c244048837c376001f20f105424180f85fe010000498b7638483b7424600f83ea1400004869fe580100004c8b44244049837c3860010f85d7010000', 'end': '0x3bf2e57', 'va': '0x3bf2df8'}, 'independent-hundred-million-finite-clamp': {'bytes': 'f20f5915715e86fc66480f7ed74821c7660f57c94839cf7f28660f28ca660f57d2660f2ed1770a660f2e0d0a6286fc7610f20f5fd1f20f100dfc6186fcf20f5dca', 'end': '0x3bf2e98', 'va': '0x3bf2e57'}, 'quantized-admission-and-complement': {'bytes': '4881fee80300000f8750020000bae80300004829f24889b424400200004889942448020000', 'end': '0x3bf2df8', 'va': '0x3bf2dd3'}, 'raw-error-carrier': {'bytes': '31d2885308e993fcffff', 'end': '0x3bf3038', 'va': '0x3bf302e'}, 'second-cast-and-saturating-complement': {'bytes': 'f2480f2cc14889c1660f28d1f20f5c15b46486fcf2480f2cfa48c1f93f4821cf4809c731c0660f2ec8480f42f8660f2e0d8b5e86fc48c7c1ffffffff480f46cfbf00e1f50548894c24584829cf480f42f8', 'end': '0x3bf2ee9', 'va': '0x3bf2e98'}, 'thousand-scale-finite-clamp': {'bytes': 'f20f1015306d86fcf20f5954241866480f7ed248b8ffffffffffffff7f4821c2660f57c048b9ffffffffffffef7f660f57c94839ca7f32660f57db660f2eda7718660f2e151f6386fc770e660f28caeb18884308e94afffffff20f5fdaf20f100d036386fcf20f5dcb', 'end': '0x3bf2d91', 'va': '0x3bf2d28'}, 'thousand-scale-saturating-cast': {'bytes': 'f2480f2cd14889d6660f28d1f20f5c15bb6586fcf2480f2cfa48c1fe3f4821f74809d731d2660f2ec8480f43d7660f2e0d925f86fc48c7c6ffffffff480f46f2b212', 'end': '0x3bf2dd3', 'va': '0x3bf2d91'}, 'token-pair-errors-and-equal-reference': {'bytes': '498d5510488dbc24500200004c89f64889942428010000e803ceae0080bc2450020000017536488d8424510200000fb600884308eb04c643080448b800000000000000804889034889d84881c4880700005b415c415d415e415f5dc380bc2460020000017510488d8424610200000fb600884308ebc448896c2448488bac2458020000b00f483bac246802000075594889ac2428020000', 'end': '0x3bf2d28', 'va': '0x3bf2c91'}}

def obligations_exact_mismatch(value):
    return None if value == EXPECTED_OBLIGATIONS_EXACT else 'obligations.json'

EXPECTED_CONTROLS_EXACT = {'rejected': [{'control': 'instruction both-token-tag-one-before-second-scale', 'file_offset': '0x3bf1e56', 'rejection': 'instruction obligation: both-token-tag-one-before-second-scale'}, {'control': 'instruction independent-hundred-million-finite-clamp', 'file_offset': '0x3bf1e97', 'rejection': 'instruction obligation: independent-hundred-million-finite-clamp'}, {'control': 'instruction quantized-admission-and-complement', 'file_offset': '0x3bf1df7', 'rejection': 'instruction obligation: quantized-admission-and-complement'}, {'control': 'instruction raw-error-carrier', 'file_offset': '0x3bf2037', 'rejection': 'instruction obligation: raw-error-carrier'}, {'control': 'instruction second-cast-and-saturating-complement', 'file_offset': '0x3bf1ee8', 'rejection': 'instruction obligation: second-cast-and-saturating-complement'}, {'control': 'instruction thousand-scale-finite-clamp', 'file_offset': '0x3bf1d90', 'rejection': 'instruction obligation: thousand-scale-finite-clamp'}, {'control': 'instruction thousand-scale-saturating-cast', 'file_offset': '0x3bf1dd2', 'rejection': 'instruction obligation: thousand-scale-saturating-cast'}, {'control': 'instruction token-pair-errors-and-equal-reference', 'file_offset': '0x3bf1d27', 'rejection': 'instruction obligation: token-pair-errors-and-equal-reference'}, {'control': 'relative 0x6476648', 'file_offset': '0xa2748', 'rejection': 'RELATIVE binding: 0x6476648'}, {'control': 'relative 0x64e7f30', 'file_offset': '0x14e3d8', 'rejection': 'RELATIVE binding: 0x64e7f30'}, {'control': 'relative 0x64e95e0', 'file_offset': '0x152788', 'rejection': 'RELATIVE binding: 0x64e95e0'}, {'control': 'relative 0x6487460', 'file_offset': '0xb7190', 'rejection': 'RELATIVE binding: 0x6487460'}, {'control': 'relative 0x64e4ea8', 'file_offset': '0x145258', 'rejection': 'RELATIVE binding: 0x64e4ea8'}, {'control': 'relative 0x64df4a0', 'file_offset': '0x1349c8', 'rejection': 'RELATIVE binding: 0x64df4a0'}, {'control': 'relative 0x64e7ac8', 'file_offset': '0x14d6a0', 'rejection': 'RELATIVE binding: 0x64e7ac8'}, {'control': 'relative 0x64768d8', 'file_offset': '0xa2a18', 'rejection': 'RELATIVE binding: 0x64768d8'}, {'control': 'relative 0x64df830', 'file_offset': '0x135418', 'rejection': 'RELATIVE binding: 0x64df830'}, {'control': 'relative 0x6493b30', 'file_offset': '0xc61d8', 'rejection': 'RELATIVE binding: 0x6493b30'}, {'control': 'relative 0x64df620', 'file_offset': '0x134e18', 'rejection': 'RELATIVE binding: 0x64df620'}, {'control': 'relative 0x64df4c0', 'file_offset': '0x134a28', 'rejection': 'RELATIVE binding: 0x64df4c0'}, {'control': 'relative 0x64e7aa0', 'file_offset': '0x14d628', 'rejection': 'RELATIVE binding: 0x64e7aa0'}, {'control': 'literal source_0x437dcd', 'file_offset': '0x437dcd', 'rejection': 'literal binding: source_0x437dcd'}, {'control': 'literal location_0x6476648', 'file_offset': '0x6474650', 'rejection': 'literal binding: location_0x6476648'}, {'control': 'literal source_0x435910', 'file_offset': '0x435910', 'rejection': 'literal binding: source_0x435910'}, {'control': 'literal location_0x6487460', 'file_offset': '0x6485468', 'rejection': 'literal binding: location_0x6487460'}, {'control': 'literal source_0x432b6f', 'file_offset': '0x432b6f', 'rejection': 'literal binding: source_0x432b6f'}, {'control': 'literal location_0x64768d8', 'file_offset': '0x64748e0', 'rejection': 'literal binding: location_0x64768d8'}, {'control': 'literal source_0x449ca9', 'file_offset': '0x449ca9', 'rejection': 'literal binding: source_0x449ca9'}, {'control': 'literal location_0x6493b30', 'file_offset': '0x6491b38', 'rejection': 'literal binding: location_0x6493b30'}, {'control': 'literal thousand', 'file_offset': '0x459a60', 'rejection': 'literal binding: thousand'}, {'control': 'literal hundred_million', 'file_offset': '0x458cd0', 'rejection': 'literal binding: hundred_million'}, {'control': 'literal two_pow64', 'file_offset': '0x459090', 'rejection': 'literal binding: two_pow64'}, {'control': 'literal two_pow63', 'file_offset': '0x459360', 'rejection': 'literal binding: two_pow63'}, {'control': 'literal largest_float_below_two_pow64', 'file_offset': '0x458d58', 'rejection': 'literal binding: largest_float_below_two_pow64'}, {'control': 'FDE range settlement', 'file_offset': '0x124245c', 'rejection': 'FDE binding: settlement'}, {'control': 'import relocation kind memcpy', 'file_offset': '0x1639b8', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol index memcpy', 'file_offset': '0x1639bc', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol name offset memcpy', 'file_offset': '0x3e8', 'rejection': 'undefined dynamic function: memcpy'}, {'control': 'import symbol text memcpy', 'file_offset': '0x3b66', 'rejection': 'undefined dynamic function: memcpy'}, {'control': 'import relocation kind memcmp', 'file_offset': '0x163a30', 'rejection': 'GLOB_DAT binding: memcmp'}, {'control': 'import symbol index memcmp', 'file_offset': '0x163a34', 'rejection': 'GLOB_DAT binding: memcmp'}, {'control': 'import symbol name offset memcmp', 'file_offset': '0x460', 'rejection': 'undefined dynamic function: memcmp'}, {'control': 'import symbol text memcmp', 'file_offset': '0x3b88', 'rejection': 'undefined dynamic function: memcmp'}], 'survived': [], 'whole_image_body_and_export_guards_bypassed': True}

def controls_exact_mismatch(value):
    return None if value == EXPECTED_CONTROLS_EXACT else 'controls.json'

EXPECTED_RELATIONS_EXACT = {'cast_cases': 204, 'counterfactuals': [{'byte': 142, 'input_hex': '0x1.0000000000000p-1', 'mutated': ['continue', 484, 516, 50000000, 50000000], 'original': ['continue', 500, 500, 50000000, 50000000], 'va': '0x459a66'}, {'byte': 131, 'input_hex': '0x1.0000000000000p+0', 'mutated': ['reject-raw-18'], 'original': ['continue', 1000, 0, 100000000, 0], 'va': '0x3bf2ddb'}, {'byte': 214, 'input_hex': '0x1.0000000000000p-1', 'mutated': ['continue', 500, 500, 766445568, 0], 'original': ['continue', 500, 500, 50000000, 50000000], 'va': '0x458cd6'}], 'examples': [{'input_hex': '0x1.d7dbf487fcb92p-11', 'projection': ['continue', 0, 1000, 90000, 99910000]}, {'input_hex': '0x1.0000000000000p-1', 'projection': ['continue', 500, 500, 50000000, 50000000]}, {'input_hex': '0x1.0000000000000p+0', 'projection': ['continue', 1000, 0, 100000000, 0]}, {'input_hex': '0x1.0020c49ba5e35p+0', 'projection': ['continue', 1000, 0, 100050000, 0]}, {'input_hex': '0x1.004189374bc6ap+0', 'projection': ['continue', 1000, 0, 100099999, 0]}], 'limits': 'Arithmetic relations assume ordinary binary64 multiplication rounding. They independently check conversion and complement algebra, not native runtime equivalence. The entry helper and token tag checks must also pass. Outer action validation can impose a stricter [0,1] domain; the internal acceptance of a projected value is not an action-level acceptance claim. Payout, state mutation and economic units remain unresolved.', 'native_operands': {'cast_upper': 1.8446744073709552e+19, 'coarse_complement': 1000, 'coarse_scale': 1000.0, 'fine_complement': 100000000, 'fine_scale': 100000000.0, 'last_representable_u64': 1.844674407370955e+19, 'limit': 1000, 'reject_condition': 135, 'signed_bias': 9.223372036854776e+18}, 'projection_cases': 102}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

EXPECTED_VALIDATION_EXACT = {'status': 'complete: focused, shared full suite, branch integrity and final packaging verified', 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'full_fdes': 1, 'measured_bytes': 6222, 'instructions': 1133, 'deep_controls_rejected': 43, 'deep_controls_survived': 0, 'relation_case_counts': {'cast_cases': 204, 'projection_cases': 102}, 'counterfactuals': 3, 'focused_command': 'python3 -m unittest discover -s tests -p test_node115_outcome_dual_fraction_scales.py -v', 'focused_tests': 4, 'focused_exit': 0, 'tool_versions': {'python': '3.14.7', 'capstone': '5.0.7', 'pytest': '9.0.2', 'gnu_objdump': 'GNU Binutils 2.47.20260726', 'llvm_objdump': 'LLVM 18.1.4'}, 'captured_code_executed_or_emulated': False, 'hosted_ci_claimed': False, 'base_validation': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'working_directory': 'hydrated checkout of the base with pinned inputs', 'exit_code': 2, 'test_files_attempted': 583, 'test_files_failed': 0, 'doctor': 'passed', 'verify': 'passed', 'catalogue-check': 'failed: pre-existing stale README.md inventory count', 'reproduce': 'passed', 'log_sha256': '5e6ef1bf4deb759c81c924c4cc5f0082be25a88fa738f6c1b9d5040300cc9917', 'recorded_at': '2026-11-04T19:08:02.029801+00:00', 'timing_note': 'The original command did not retain start/end timestamps; none are inferred.'}, 'common_suite': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T18:36:47.773911+00:00', 'finished_at': '2026-11-04T19:40:50.220425+00:00', 'elapsed_seconds': 3842.364782957826, 'exit_code': 0, 'test_files_attempted': 584, 'test_files_failed': 0, 'source_branch': 'feature/node115-outcome-dual-fraction-scales', 'existing_test_files': 583, 'added_test_file': 'test_node115_outcome_dual_fraction_scales.py'}, 'shared_result_reuse': 'The complete suite ran once on branch61, with all 583 base test files and its new packet test file passing. All 8,631 base-tracked regular files (324,894,831 bytes per worktree) were SHA-256 identical in the base and all 15 prepared branches. Generated catalogue documents are excluded from that comparison and checked independently. Each branch has its own four focused tests and independent doctor, verify, catalogue-check, reproduce and manifest tests. This is not a claim of 15 separate full-suite runs.', 'initial_interrupted_attempt': {'branch': 'feature/node115-outcome-dual-fraction-scales', 'exit_code': 130, 'cause': 'The first after-change run was intentionally interrupted after discovering unmaterialized historical LFS research logs. Inputs were hydrated and the full command rerun to completion.', 'counts_as_passing_validation': False}, 'logs': {'base-full-suite.log.bz2': {'source_sha256': '5e6ef1bf4deb759c81c924c4cc5f0082be25a88fa738f6c1b9d5040300cc9917', 'retained_sha256': '6bf045293e4794e784e816a60fbff9c8a05e2f98bad7f221e9f6beeb984f6738', 'compression': 'bzip2', 'normalization': 'none'}, 'shared-full-suite.log.bz2': {'source_sha256': '9ec3b97155139c8ebf15060734af8d1cb0c0f04c72e0e94465c82835849f925e', 'retained_sha256': '93eb33785848d8bbfcfc093b9dde5e2562953d50dfa92ecb1d9eaea722f0975f', 'compression': 'bzip2', 'normalization': 'none'}, 'initial-interrupted-lfs-setup.log.bz2': {'source_sha256': '1456d8c422c9ecc5b574139d1aace0f5d1d4224ef57d223f2c82f80ab7834ce2', 'retained_sha256': '16afa5d4105f7768ccc805f2c9b33d78639ee2a5828cecb477ee3f8183c45226', 'compression': 'bzip2', 'normalization': 'none'}, 'common-inputs.sha256.bz2': {'source_sha256': '5d37f8d785c50a6b367b2033d834cc28459f5ceb62bff1eb070b63afc950c0cf', 'retained_sha256': 'b0341d238605fbc1c27ea1ca62fa5b9a3487739c805a93219aeb9fe15e8a851d', 'compression': 'bzip2', 'normalization': 'none'}, 'pr-census.json.bz2': {'source_sha256': 'c76bd814f15f9afe6137cf0d4b27b85e0e7010217c3c2d9dd5c4ddbc7e2f3d12', 'retained_sha256': 'c380fb70fa6d89161cc2db2bef3300534c10801959287ede07a22e5adc0b57cc', 'compression': 'bzip2', 'normalization': 'none'}, 'final-packaging.log': {'source_sha256': '16689e9aa6f4158738d7a047c1f62e718e1815264cb158ff91be9744e3dcdade', 'retained_sha256': '16689e9aa6f4158738d7a047c1f62e718e1815264cb158ff91be9744e3dcdade', 'normalization': 'none'}}, 'packaged_at': '2026-11-04T19:41:14.853925+00:00', 'final_packaging': {'commands': [['make', 'catalogue-check'], ['/private/tmp/hl-review1303-venv/bin/python', 'tools/verify_packets.py'], ['git', 'diff', '--cached', '--check']], 'started_at': '2026-11-04T19:41:18.860242+00:00', 'finished_at': '2026-11-04T19:41:37.791323+00:00', 'exit_codes': [0, 0, 0]}, 'independent_integrity_source': 'The full command ran directly on this branch and includes doctor, verify, catalogue-check and reproduce; the final packaging rechecks this branch after log/audit updates.'}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_SCOPE_AUDIT_EXACT = {'scope': 'Node #115 outcome settlement: separate binary64 scaling by 1000 and 100000000, conversion/admission, paired complements, and observed token-pair preconditions; downstream payout and accounting excluded.', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'candidate_fde_start_va': '0x3bf2be0', 'snapshot': {'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390', 'all_state_pr_count': 2874, 'open': 232, 'closed_including_merged': 2642, 'changed_file_records_returned': 57285, 'file_records_without_patch': 14816, 'pull_list_sha256': '01bbbbcdac7ee9a9398655c8d9d84cf4979c208f3ecc30ea8e55b8fa6e93be7e', 'audit_sha256': 'e37559fe2bfc18c373c06ac639e98ae16448369cc78ad6b27c4096b0335d5383', 'cache_policy': 'Previous file responses reused only when both head and base SHAs and response SHA-256 matched; 23 new PR file lists fetched. PR titles and bodies refreshed.', 'limitations': "File API omitted patches for 14816 records; PR 1151 reached GitHub's 3000-file cap. Previous text cache and new available patches were searched; unreturned patches, inaccessible content, deleted branches, undisclosed work and nonmatching terminology can hide overlap. Numerical address matches across target releases cannot establish identity. This is not proof of global uniqueness."}, 'semantic_searches': [{'corpus': 'all refreshed PR titles and available bodies', 'pattern': 'outcome|settle.{0,20}(fraction|outcome)|payout', 'method': 'case-insensitive regular-expression search; matching primary outcomes reviewed'}, {'corpus': 'previous PR text cache plus newly fetched changed-file JSON', 'pattern': 'settle.{0,40}(1000|1e3|0x3e8|100000000|1e8|5f5e100)|(1000|1e3|0x3e8|100000000|1e8|5f5e100).{0,40}settle', 'method': 'case-insensitive regular-expression search and contextual review of relevant matches'}, {'corpus': 'previous PR text cache plus newly fetched changed-file JSON', 'pattern': 'settle.{0,50}(quantiz|round|1000)', 'method': 'case-insensitive regular-expression search and contextual review'}], 'related_prior_work': [{'pr': 997, 'scope': 'Node #94 OutcomeDeploy dispatch, question and settlement wrapper gates, and legal fraction domain; explicitly excludes payout body behind settle call.', 'distinction': 'Outer fraction validation is prior work; it does not establish the inner 1000/100000000 conversion described by this packet.'}, {'pr': 1859, 'scope': 'Node #94 question settlement membership, exactly-one-winner binary64 comparison and ordered settlement batch; converter and settlement wrapper external.', 'distinction': 'Does not claim inner two-scale settlement conversion.'}, {'pr': 460, 'scope': 'Node #94 user outcome split, merge, merge-question and negate amount gates and leg builders.', 'distinction': 'Separate operations from bounded settlement-fraction conversion.'}, {'pr': 454, 'scope': 'Node #94 generated outcome leg pricing, bounds, and row preparation.', 'distinction': 'Generated leg pricing rather than settlement fraction conversion.'}, {'pr': 419, 'scope': 'Node #94 outcome deploy mark and 100000000 input provenance.', 'distinction': 'Deploy mark, not two-scale settlement fraction conversion.'}, {'pr': 1163, 'scope': 'Node #94 pro-rata spot payout ordering and dust.', 'distinction': 'Different spot payout path; no claim to outcome fraction quantization identified.'}, {'pr': 2519, 'scope': 'Node #115 user outcome admission and amount precheck.', 'distinction': 'Different user-outcome handler; parser and operation-specific accounting left opaque.'}, {'pr': 2576, 'scope': 'Node #115 canonical outcome-token symbol resolution.', 'distinction': 'Symbol parsing and metadata lookup, not settlement fraction conversion.'}], 'finding': 'No overlapping claim for the described inner two-scale conversion was found in searched available text. This is a bounded search result with the stated limitations, not a guarantee that no prior or concurrent work exists.', 'final_interim_refresh': {'all_state_count': 2878, 'open_count': 236, 'closed_including_merged': 2642, 'new_prs': [2878, 2879, 2880, 2881], 'changed_existing_head_or_base': [2843], 'changed_file_records_returned': 57350, 'file_records_without_patch': 14818, 'open_issues_excluding_pulls': 0, 'pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'changed_file_response_sha256': {'2843': '2d847c582edb8d5becbc8c23446e1eb3148ce0abf1618a0ff38fdb1dea3dbb18', '2878': 'cb3025d55d88b7591ef0f4f649043bef186dce4b554c62e9e8e5d78d4b779fee', '2879': '827a1d9ad8b17ea69561af8bf53df4c7def1def1574a1dc79028ddc48444cf71', '2880': '41f30960984b9e4fb3b036fa917356f8d953a8087aafec0203124a61d0a56b61', '2881': 'b567dda9fdca039b85589da08904f4f0be9e6f1c655ba93af38ae43b188cbe41'}, 'main': '05bc2de303c05525b71e7e257426e741bc66a390', 'authenticated_login': 'thegeronimo', 'limits': 'Interim all-state snapshot, before publication; 14818 returned file records omit patch text and PR 1151 hit the 3000-file endpoint limit. Missing patches, unpublished work, terminology differences and subsequent changes can hide overlap.', 'semantic_review': 'Read bodies and available changed-file patches for new 2878-2881 and changed-head 2843. No matching scoped question found, subject to stated limits.'}, 'final_live_refresh': {'checked_at_utc': '2026-11-04 19:40 UTC', 'authenticated_login': 'thegeronimo', 'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390', 'current_all_state_count': 2849, 'current_open': 233, 'current_closed_including_merged': 2616, 'previously_observed_absent_count': 32, 'previously_observed_absent_prs': [55, 88, 313, 526, 631, 692, 1059, 1718, 1748, 1804, 1851, 1893, 2262, 2294, 2300, 2308, 2340, 2355, 2385, 2414, 2428, 2476, 2497, 2587, 2599, 2611, 2816, 2843, 2852, 2854, 2857, 2877], 'union_count': 2881, 'new_prs_since_previous_snapshot': [2882, 2883, 2884], 'changed_current_head_or_base': [], 'open_issues_excluding_pulls': 0, 'current_pull_list_sha256': '03b33fe938482a58e28bf23133072c02da98aaeeb80f6af99dde182b9beeb349', 'historical_pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'new_file_response_sha256': {'2882': 'f01f0cc9b574165902e921adc204e20e5ed52391682a4b6ad50577d0c28139cb', '2883': '62147ac233c07815ca31198c3f9995af5a44565ba6d0240d5109e43c0343e814', '2884': 'fe3bc6e0036e4af2e8690ffc9d55aa1966218d7beb550287488284d4beeced81'}, 'file_records_in_union_last_observed': 57391, 'file_records_without_patch_in_union_last_observed': 14819, 'limits': '32 previously observed pull requests are absent from the current listing; selected direct lookups returned HTTP 404. Historical metadata and last-observed file responses are retained; disappearance cause and later changes are unknown. The union includes them for overlap review. File API omitted 14819 last-observed patches and PR 1151 reached the 3000-file cap; alternate terminology, missing patches, unpublished work and subsequent changes limit conclusions.', 'new_pr_review': 'Read metadata and all available changed-file patches for #2882-#2884; #2883 implements the previously credited #974 packed permit capacity/CAS primitive and explicitly leaves provider/lifecycle behavior open. This is related context to #65, not its registry reuse/pruning claim. #2882 and #2884 concern unrelated newline control and allocator callers.'}}

def scope_audit_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_AUDIT_EXACT else 'scope-audit.json'

EXPECTED_COMMON_INPUTS_EXACT = {'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'method': 'SHA-256 of every base-tracked regular file in base and each prepared worktree, including materialized LFS inputs and generated inventory outputs. Submodule commit identities separately verified by make verify. New packet and test paths are excluded by construction. Generated README.md, docs/PROGRESS.md, docs/COMPONENTS.md and docs/assets/research-progress.svg are excluded and validated separately by catalogue-check.', 'regular_files_compared': 8631, 'bytes_per_worktree': 324894831, 'worktrees': 16, 'manifest_sha256': '5d37f8d785c50a6b367b2033d834cc28459f5ceb62bff1eb070b63afc950c0cf', 'mismatches': []}

def common_inputs_exact_mismatch(value):
    return None if value == EXPECTED_COMMON_INPUTS_EXACT else 'common-inputs.json'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    data = TARGET.read_bytes()
    result = build(data)
    require(not obligations_exact_mismatch(json.loads((PACKET / 'obligations.json').read_text())), 'obligations.json exact mismatch')
    require(not controls_exact_mismatch(json.loads((PACKET / 'controls.json').read_text())), 'controls.json exact mismatch')
    require(not relations_exact_mismatch(json.loads((PACKET / 'relations.json').read_text())), 'relations.json exact mismatch')
    require(not validation_exact_mismatch(json.loads((PACKET / 'validation.json').read_text())), 'validation.json exact mismatch')
    require(not scope_audit_exact_mismatch(json.loads((PACKET / 'scope-audit.json').read_text())), 'scope-audit.json exact mismatch')
    require(not common_inputs_exact_mismatch(json.loads((PACKET / 'common-inputs.json').read_text())), 'common-inputs.json exact mismatch')
    outputs = {'records.json': result}
    if args.controls:
        outputs['controls.json'] = controls(data)
    for name, value in outputs.items():
        text = encoded(value)
        if args.write:
            (PACKET / name).write_text(text)
        else:
            require((PACKET / name).read_text() == text, 'regeneration mismatch: ' + name)
    print(f"PASS: {len(result['bodies'])} complete FDEs / {result['measured_bytes']} bytes")
    if args.controls:
        print(f"PASS: {len(outputs['controls.json']['rejected'])} deep corruption controls")


if __name__ == '__main__':
    main()
