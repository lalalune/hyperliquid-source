#!/usr/bin/env python3
"""Authenticate node115 bole-three-attempt-selection; static reads only, no capture execution."""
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
BODIES = {'attempt_owner': (45830816, 45836502, 18381616, '879e56724ec4d83c7b7ef7699fa08a1f6b3a12ecd72f50972d828c02a5b2fe13')}
SLOTS = {105174488: 4519419, 105805872: 57278528, 105772192: 104193584, 105773816: 104791744, 105805864: 57278976, 105805880: 57230768, 105411704: 4453267, 105795240: 72502848, 105411680: 4413712, 105055424: 4475369, 105773104: 23596048, 105772224: 23596203}
SUPPORT = {}
LITERALS = {'source_0x44f5fb': (4519419, b'l1/src/bole/user_state.rs'), 'location_0x644d5d8': (105174496, b'\x19\x00\x00\x00\x00\x00\x00\x00\xef\x00\x00\x00,\x00\x00\x00'), 'source_0x43f393': (4453267, b'l1/src/qtys/impl_wei.rs'), 'location_0x6487478': (105411712, b'\x17\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\x01\x00\x00\x00'), 'source_0x435910': (4413712, b'l1/src/qtys/mod.rs'), 'location_0x6487460': (105411688, b'\x12\x00\x00\x00\x00\x00\x00\x00C\x03\x00\x00\x01\x00\x00\x00'), 'source_0x4449e9': (4475369, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs'), 'location_0x64304c0': (105055432, b'Z\x00\x00\x00\x00\x00\x00\x002\x01\x00\x00.\x00\x00\x00'), 'coefficient_099': (45831006, b'\xaeG\xe1z\x14\xae\xef?'), 'coefficient_09': (45831036, b'\xcd\xcc\xcc\xcc\xcc\xcc\xec?'), 'one': (4559032, b')\\\x8f\xc2\xf5(\xf0?'), 'two_pow64': (4558992, b'\x00\x00\x00\x00\x00\x00\xf0C'), 'two_pow63': (4559712, b'\x00\x00\x00\x00\x00\x00\xe0C'), 'largest_float_below_two_pow64': (4558168, b'\xff\xff\xff\xff\xff\xff\xefC')}
IMPORTS = {105772296: (7, 'memcpy')}
INCOMING = {'attempt_owner': []}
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
            row['scope'] = 'BOLE-associated helper tries unscaled, binary64 0.99 and binary64 0.9 quantity descriptors in order, with at most three attempts. Input qword+0 nonzero stops after the first; zero permits continuation only for raw result tags3 or4 and calls an opaque base helper afresh on each iteration. Each percentage applies to that attempt base, not the previous scaled value. Final raw4 becomes raw3 with error byte5; other results retain the latest payload. Inner accounting, caller meaning and helper effects remain unresolved or credited context.'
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


EXPECTED_OBLIGATIONS_EXACT = {'final-raw-four-normalization': {'bytes': '488b9c2428030000488d7b084983ff04750bc6070541bf03000000eb13ba10010000488db42478050000ff15f68c92034c893b4889d8', 'end': '0x2bb6818', 'va': '0x2bb67e2'}, 'latest-result-and-exact-retry-tags': {'bytes': '4989df89e94c89bc247005000089cd888c2478050000baff000000488dbc2479050000488db42489060000ff15529b9203488b84243801000048898424780600000fb6442405888424800600004883bc2440010000000f85010e0000498d47fb4883f8fe0f82f30d000049ffc54983fd030f8514faffffe9e10d0000', 'end': '0x2bb5a01', 'va': '0x2bb5985'}, 'per-attempt-source-reload-and-optional-helper': {'bytes': '41bf040000004531ed4c89742438904c89e848c1e004488d8c2440050000488b1c01f20f105401088b84245001000089842448030000488b84244801000048898424400300004c8bb4243803000080bc2440010000000f857e000000f20f1154245866c7842498010000000048c784248801000000000000488d7c2460488bb424a8000000488b542448488b4c24104c8b8424300100004c8d8c2488010000ff742418ffb42438030000e8504c00004883c410807c24600074150fb64c2461b803000000e9a6000000660f1f4400004c8b742468f20f10542458', 'end': '0x2bb54db', 'va': '0x2bb5401'}, 'scaled-attempt-validation-and-u64-cast': {'bytes': '4885db0f84f0000000660f57c0660f2ed0b803000000b102727bf20f1005bb3b8afd660f2ec2726d66490f6ec6660f620500bd89fd660f5c0558ac89fd660f28c8660f15c8f20f58c8f20f59d166480f7ed048b9ffffffffffffff7f4821c8660f57c048b9ffffffffffffef7f4839c87f3f660f2ec27725660f2e15353b8afd771b660f28c2eb29666666662e0f1f8400000000004989c7e912040000660f57c9f20f5fcaf20f1005083b8afdf20f5dc1f2480f2cc04889c148c1f93f660f28c8f20f5c0dbc3d8afdf2480f2cd14821ca4809c2660f57c9660f2ec141be000000004c0f43f2660f2e058f378afd48c7c0ffffffff4c0f47f0', 'end': '0x2bb55d4', 'va': '0x2bb54db'}, 'three-local-attempt-descriptors': {'bytes': '48c78424700500000400000048c78424380500000300000048c78424400500000000000048c78424500500000100000048b8ae47e17a14aeef3f488984245805000048c78424600500000100000048b8cdccccccccccec3f4889842468050000', 'end': '0x2bb538c', 'va': '0x2bb532c'}}

def obligations_exact_mismatch(value):
    return None if value == EXPECTED_OBLIGATIONS_EXACT else 'obligations.json'

EXPECTED_CONTROLS_EXACT = {'rejected': [{'control': 'instruction final-raw-four-normalization', 'file_offset': '0x2bb5817', 'rejection': 'instruction obligation: final-raw-four-normalization'}, {'control': 'instruction latest-result-and-exact-retry-tags', 'file_offset': '0x2bb4a00', 'rejection': 'instruction obligation: latest-result-and-exact-retry-tags'}, {'control': 'instruction per-attempt-source-reload-and-optional-helper', 'file_offset': '0x2bb44da', 'rejection': 'instruction obligation: per-attempt-source-reload-and-optional-helper'}, {'control': 'instruction scaled-attempt-validation-and-u64-cast', 'file_offset': '0x2bb45d3', 'rejection': 'instruction obligation: scaled-attempt-validation-and-u64-cast'}, {'control': 'instruction three-local-attempt-descriptors', 'file_offset': '0x2bb438b', 'rejection': 'instruction obligation: three-local-attempt-descriptors'}, {'control': 'relative 0x644d5d8', 'file_offset': '0x72838', 'rejection': 'RELATIVE binding: 0x644d5d8'}, {'control': 'relative 0x64e7830', 'file_offset': '0x14ced8', 'rejection': 'RELATIVE binding: 0x64e7830'}, {'control': 'relative 0x64df4a0', 'file_offset': '0x1349c8', 'rejection': 'RELATIVE binding: 0x64df4a0'}, {'control': 'relative 0x64dfaf8', 'file_offset': '0x135c58', 'rejection': 'RELATIVE binding: 0x64dfaf8'}, {'control': 'relative 0x64e7828', 'file_offset': '0x14cec0', 'rejection': 'RELATIVE binding: 0x64e7828'}, {'control': 'relative 0x64e7838', 'file_offset': '0x14cef0', 'rejection': 'RELATIVE binding: 0x64e7838'}, {'control': 'relative 0x6487478', 'file_offset': '0xb71a8', 'rejection': 'RELATIVE binding: 0x6487478'}, {'control': 'relative 0x64e4ea8', 'file_offset': '0x145258', 'rejection': 'RELATIVE binding: 0x64e4ea8'}, {'control': 'relative 0x6487460', 'file_offset': '0xb7190', 'rejection': 'RELATIVE binding: 0x6487460'}, {'control': 'relative 0x64304c0', 'file_offset': '0x50050', 'rejection': 'RELATIVE binding: 0x64304c0'}, {'control': 'relative 0x64df830', 'file_offset': '0x135418', 'rejection': 'RELATIVE binding: 0x64df830'}, {'control': 'relative 0x64df4c0', 'file_offset': '0x134a28', 'rejection': 'RELATIVE binding: 0x64df4c0'}, {'control': 'literal source_0x44f5fb', 'file_offset': '0x44f5fb', 'rejection': 'literal binding: source_0x44f5fb'}, {'control': 'literal location_0x644d5d8', 'file_offset': '0x644b5e0', 'rejection': 'literal binding: location_0x644d5d8'}, {'control': 'literal source_0x43f393', 'file_offset': '0x43f393', 'rejection': 'literal binding: source_0x43f393'}, {'control': 'literal location_0x6487478', 'file_offset': '0x6485480', 'rejection': 'literal binding: location_0x6487478'}, {'control': 'literal source_0x435910', 'file_offset': '0x435910', 'rejection': 'literal binding: source_0x435910'}, {'control': 'literal location_0x6487460', 'file_offset': '0x6485468', 'rejection': 'literal binding: location_0x6487460'}, {'control': 'literal source_0x4449e9', 'file_offset': '0x4449e9', 'rejection': 'literal binding: source_0x4449e9'}, {'control': 'literal location_0x64304c0', 'file_offset': '0x642e4c8', 'rejection': 'literal binding: location_0x64304c0'}, {'control': 'literal coefficient_099', 'file_offset': '0x2bb435e', 'rejection': 'instruction obligation: three-local-attempt-descriptors'}, {'control': 'literal coefficient_09', 'file_offset': '0x2bb437c', 'rejection': 'instruction obligation: three-local-attempt-descriptors'}, {'control': 'literal one', 'file_offset': '0x4590b8', 'rejection': 'literal binding: one'}, {'control': 'literal two_pow64', 'file_offset': '0x459090', 'rejection': 'literal binding: two_pow64'}, {'control': 'literal two_pow63', 'file_offset': '0x459360', 'rejection': 'literal binding: two_pow63'}, {'control': 'literal largest_float_below_two_pow64', 'file_offset': '0x458d58', 'rejection': 'literal binding: largest_float_below_two_pow64'}, {'control': 'FDE range attempt_owner', 'file_offset': '0x1187b3c', 'rejection': 'FDE binding: attempt_owner'}, {'control': 'import relocation kind memcpy', 'file_offset': '0x1639b8', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol index memcpy', 'file_offset': '0x1639bc', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol name offset memcpy', 'file_offset': '0x3e8', 'rejection': 'undefined dynamic function: memcpy'}, {'control': 'import symbol text memcpy', 'file_offset': '0x3b66', 'rejection': 'undefined dynamic function: memcpy'}], 'survived': [], 'whole_image_body_and_export_guards_bypassed': True}

def controls_exact_mismatch(value):
    return None if value == EXPECTED_CONTROLS_EXACT else 'controls.json'

EXPECTED_RELATIONS_EXACT = {'counterfactuals': [{'byte': 62, 'inputs': [0, 0, [10000, 20000, 30000], [3, 3, 0]], 'mutated': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 0, 'tag': 3}, {'base': 30000, 'helper_called': True, 'index': 2, 'quantity': 27000, 'tag': 0}], 'final_error': 'latest payload', 'final_tag': 0}, 'original': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 19800, 'tag': 3}, {'base': 30000, 'helper_called': True, 'index': 2, 'quantity': 27000, 'tag': 0}], 'final_error': 'latest payload', 'final_tag': 0}, 'va': '0x2bb5365'}, {'byte': 2, 'inputs': [0, 0, [10000, 20000, 30000], [3, 3, 0]], 'mutated': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 19800, 'tag': 3}], 'final_error': 'latest payload', 'final_tag': 3}, 'original': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 19800, 'tag': 3}, {'base': 30000, 'helper_called': True, 'index': 2, 'quantity': 27000, 'tag': 0}], 'final_error': 'latest payload', 'final_tag': 0}, 'va': '0x2bb59f5'}, {'byte': 250, 'inputs': [0, 0, [10000, 20000, 30000], [3, 3, 0]], 'mutated': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}], 'final_error': 'latest payload', 'final_tag': 3}, 'original': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 19800, 'tag': 3}, {'base': 30000, 'helper_called': True, 'index': 2, 'quantity': 27000, 'tag': 0}], 'final_error': 'latest payload', 'final_tag': 0}, 'va': '0x2bb59e4'}], 'examples': [{'mode': 0, 'result': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 19800, 'tag': 3}, {'base': 30000, 'helper_called': True, 'index': 2, 'quantity': 27000, 'tag': 0}], 'final_error': 'latest payload', 'final_tag': 0}, 'tags': [3, 3, 0]}, {'mode': 0, 'result': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 4}, {'base': 20000, 'helper_called': True, 'index': 1, 'quantity': 19800, 'tag': 4}, {'base': 30000, 'helper_called': True, 'index': 2, 'quantity': 27000, 'tag': 4}], 'final_error': 5, 'final_tag': 3}, 'tags': [4, 4, 4]}, {'mode': 0, 'result': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 0}], 'final_error': 'latest payload', 'final_tag': 0}, 'tags': [0, 3, 3]}, {'mode': 1, 'result': {'attempts': [{'base': 12345, 'helper_called': False, 'index': 0, 'quantity': 12345, 'tag': 3}], 'final_error': 'latest payload', 'final_tag': 3}, 'tags': [3, 3, 0]}, {'mode': 256, 'result': {'attempts': [{'base': 10000, 'helper_called': True, 'index': 0, 'quantity': 10000, 'tag': 3}], 'final_error': 'latest payload', 'final_tag': 3}, 'tags': [3, 3, 0]}], 'limits': 'Each inner attempt result and opaque helper base is supplied explicitly. This checks selection and quantity preparation, not inner-accounting equivalence, rollback, helper purity, or liquidation effects. Python binary64 uses round-to-nearest/ties-to-even; captured-code execution/emulation is not performed. Noncanonical mode words are distinguished because the native helper selector is one byte while the retry stop selector is a full qword.', 'native_operands': {'attempt_count': 3, 'coefficients': [None, 0.99, 0.9], 'normalized_error': 5, 'normalized_tag': 3, 'retry_subtract': 5, 'retry_unsigned_threshold': 18446744073709551614, 'unresolved_tag': 4}, 'quantity_cases': 6, 'retry_cases': 258, 'selection_cases': 1715}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

EXPECTED_VALIDATION_EXACT = {'status': 'complete: focused, shared full suite, branch integrity and final packaging verified', 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'full_fdes': 1, 'measured_bytes': 5686, 'instructions': 1021, 'deep_controls_rejected': 36, 'deep_controls_survived': 0, 'relation_case_counts': {'quantity_cases': 6, 'retry_cases': 258, 'selection_cases': 1715}, 'counterfactuals': 3, 'focused_command': 'python3 -m unittest discover -s tests -p test_node115_bole_three_attempt_selection.py -v', 'focused_tests': 4, 'focused_exit': 0, 'tool_versions': {'python': '3.14.7', 'capstone': '5.0.7', 'pytest': '9.0.2', 'gnu_objdump': 'GNU Binutils 2.47.20260726', 'llvm_objdump': 'LLVM 18.1.4'}, 'captured_code_executed_or_emulated': False, 'hosted_ci_claimed': False, 'final_independent_integrity': {'command': ['make', 'doctor', 'verify', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T18:57:26.382783+00:00', 'finished_at': '2026-11-04T18:57:55.861690+00:00', 'exit_code': 0, 'manifest_recheck_command': ['/private/tmp/hl-review1303-venv/bin/python', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_verify_packets.py', '-v'], 'manifest_recheck_tests': 12, 'manifest_recheck_exit': 0}, 'logs': {'final-integrity.log': {'source_sha256': '5d2813ca4a20022ac842545bdaac937746a8eca8e17270fb37a3e3a14e4c53eb', 'retained_sha256': '5d2813ca4a20022ac842545bdaac937746a8eca8e17270fb37a3e3a14e4c53eb', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'base-full-suite.log.bz2': {'source_sha256': '5e6ef1bf4deb759c81c924c4cc5f0082be25a88fa738f6c1b9d5040300cc9917', 'retained_sha256': '6bf045293e4794e784e816a60fbff9c8a05e2f98bad7f221e9f6beeb984f6738', 'compression': 'bzip2', 'normalization': 'none'}, 'shared-full-suite.log.bz2': {'source_sha256': '9ec3b97155139c8ebf15060734af8d1cb0c0f04c72e0e94465c82835849f925e', 'retained_sha256': '93eb33785848d8bbfcfc093b9dde5e2562953d50dfa92ecb1d9eaea722f0975f', 'compression': 'bzip2', 'normalization': 'none'}, 'initial-interrupted-lfs-setup.log.bz2': {'source_sha256': '1456d8c422c9ecc5b574139d1aace0f5d1d4224ef57d223f2c82f80ab7834ce2', 'retained_sha256': '16afa5d4105f7768ccc805f2c9b33d78639ee2a5828cecb477ee3f8183c45226', 'compression': 'bzip2', 'normalization': 'none'}, 'common-inputs.sha256.bz2': {'source_sha256': '5d37f8d785c50a6b367b2033d834cc28459f5ceb62bff1eb070b63afc950c0cf', 'retained_sha256': 'b0341d238605fbc1c27ea1ca62fa5b9a3487739c805a93219aeb9fe15e8a851d', 'compression': 'bzip2', 'normalization': 'none'}, 'pr-census.json.bz2': {'source_sha256': 'c76bd814f15f9afe6137cf0d4b27b85e0e7010217c3c2d9dd5c4ddbc7e2f3d12', 'retained_sha256': 'c380fb70fa6d89161cc2db2bef3300534c10801959287ede07a22e5adc0b57cc', 'compression': 'bzip2', 'normalization': 'none'}, 'final-packaging.log': {'source_sha256': '56f9a713cd65c5f95606d8a6d93a1eea1e7294585f5ba3931efa442bb39681bc', 'retained_sha256': '56f9a713cd65c5f95606d8a6d93a1eea1e7294585f5ba3931efa442bb39681bc', 'normalization': 'none'}}, 'base_validation': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'working_directory': 'hydrated checkout of the base with pinned inputs', 'exit_code': 2, 'test_files_attempted': 583, 'test_files_failed': 0, 'doctor': 'passed', 'verify': 'passed', 'catalogue-check': 'failed: pre-existing stale README.md inventory count', 'reproduce': 'passed', 'log_sha256': '5e6ef1bf4deb759c81c924c4cc5f0082be25a88fa738f6c1b9d5040300cc9917', 'recorded_at': '2026-11-04T19:08:02.029801+00:00', 'timing_note': 'The original command did not retain start/end timestamps; none are inferred.'}, 'common_suite': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T18:36:47.773911+00:00', 'finished_at': '2026-11-04T19:40:50.220425+00:00', 'elapsed_seconds': 3842.364782957826, 'exit_code': 0, 'test_files_attempted': 584, 'test_files_failed': 0, 'source_branch': 'feature/node115-outcome-dual-fraction-scales', 'existing_test_files': 583, 'added_test_file': 'test_node115_outcome_dual_fraction_scales.py'}, 'shared_result_reuse': 'The complete suite ran once on branch61, with all 583 base test files and its new packet test file passing. All 8,631 base-tracked regular files (324,894,831 bytes per worktree) were SHA-256 identical in the base and all 15 prepared branches. Generated catalogue documents are excluded from that comparison and checked independently. Each branch has its own four focused tests and independent doctor, verify, catalogue-check, reproduce and manifest tests. This is not a claim of 15 separate full-suite runs.', 'initial_interrupted_attempt': {'branch': 'feature/node115-outcome-dual-fraction-scales', 'exit_code': 130, 'cause': 'The first after-change run was intentionally interrupted after discovering unmaterialized historical LFS research logs. Inputs were hydrated and the full command rerun to completion.', 'counts_as_passing_validation': False}, 'packaged_at': '2026-11-04T19:41:17.383977+00:00', 'final_packaging': {'commands': [['make', 'catalogue-check'], ['/private/tmp/hl-review1303-venv/bin/python', 'tools/verify_packets.py'], ['git', 'diff', '--cached', '--check']], 'started_at': '2026-11-04T19:44:22.163552+00:00', 'finished_at': '2026-11-04T19:44:41.852473+00:00', 'exit_codes': [0, 0, 0]}}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_SCOPE_AUDIT_EXACT = {'scope': 'Node115 l1/src/bole/user_state.rs bounded three-attempt selection within owner 0x2bb52a0: unscaled, 0.99, 0.9 candidate sequence; optional-input gating, fresh base helper per attempted candidate, retry only raw result tags 3 and 4, final raw4 normalization. Final business meaning of status and downstream mutation remain opaque.', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'candidate_owner_fde_start_va': '0x2bb52a0', 'candidate_interval': ['0x2bb52a0', '0x2bb68d6'], 'snapshot': {'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390', 'all_state_pr_count': 2874, 'open': 232, 'closed_including_merged': 2642, 'changed_file_records_returned': 57285, 'file_records_without_patch': 14816, 'pull_list_sha256': '01bbbbcdac7ee9a9398655c8d9d84cf4979c208f3ecc30ea8e55b8fa6e93be7e', 'audit_sha256': 'e37559fe2bfc18c373c06ac639e98ae16448369cc78ad6b27c4096b0335d5383', 'cache_policy': 'Previous file responses reused only when both head and base SHAs and response SHA-256 matched; 23 new PR file lists fetched. PR titles and bodies refreshed.', 'limitations': "File API omitted patches for 14816 records; PR 1151 reached GitHub's 3000-file cap. Previous text cache and new available patches were searched; unreturned patches, inaccessible content, deleted branches, undisclosed work and nonmatching terminology can hide overlap. Numerical address matches across target releases cannot establish identity. This is not proof of global uniqueness."}, 'semantic_searches': [{'corpus': 'all-state PR text cache and available PR metadata', 'pattern': 'BOLE|backstop|liquidation combined with retry|attempt|0.99|0.9|99%|90% and direct reading #944, #986, #1021, #2274, #278', 'method': 'case-insensitive search and manual inspection; numeric search alone is not semantic uniqueness'}, {'corpus': 'same', 'pattern': '2bb52a0|2bba100', 'method': 'address check; same-release/cross-release address coincidence is not proof of uniqueness'}], 'related_prior_work': [{'pr': 2598, 'scope': 'Node115 identifies 0x2bb52a0 as sub-lookup clone, pins digest/FDE and describes its record-tail memcpy production, but does not describe the attempt sequence or retry conditions. Distinguish claims clearly; caller business meaning remains open.'}, {'pr': 986, 'scope': 'Node94 system-user pass, release on row-collector failure other than 0x11, distinct outer policy. Need maintain explicit caller-identity limitation until linked.'}, {'pr': 1021, 'scope': 'Node94 liquidation user sweep, row move and order-amount scaling; no bounded three-attempt selection located.'}, {'pr': 944, 'scope': 'Node94 apply_bole_liquidations sequence and debt flag; reports pass and sweep without this three-attempt contract.'}, {'pr': 2274, 'scope': 'Node115 BOLE free-entry selection and counter ordering, different selection.'}, {'pr': 278, 'scope': 'Node94 BOLE generated order price multiplication. Its 0.99 is a standalone formula test input, not the three-attempt policy.'}], 'finding': 'No matching claim for this bounded question was identified in the available searched history. Omitted patches, the large-PR API cap, alternate terminology, unpublished work and later changes limit this conclusion.', 'limitations': ['The base helper, inner accounting, final business meanings, network and runtime effects remain opaque.', 'The all-state search cannot exclude equivalent work in omitted patches, unpublished work, alternate terminology or subsequent changes.'], 'final_interim_refresh': {'all_state_count': 2878, 'open_count': 236, 'closed_including_merged': 2642, 'new_prs': [2878, 2879, 2880, 2881], 'changed_existing_head_or_base': [2843], 'changed_file_records_returned': 57350, 'file_records_without_patch': 14818, 'open_issues_excluding_pulls': 0, 'pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'changed_file_response_sha256': {'2843': '2d847c582edb8d5becbc8c23446e1eb3148ce0abf1618a0ff38fdb1dea3dbb18', '2878': 'cb3025d55d88b7591ef0f4f649043bef186dce4b554c62e9e8e5d78d4b779fee', '2879': '827a1d9ad8b17ea69561af8bf53df4c7def1def1574a1dc79028ddc48444cf71', '2880': '41f30960984b9e4fb3b036fa917356f8d953a8087aafec0203124a61d0a56b61', '2881': 'b567dda9fdca039b85589da08904f4f0be9e6f1c655ba93af38ae43b188cbe41'}, 'main': '05bc2de303c05525b71e7e257426e741bc66a390', 'authenticated_login': 'thegeronimo', 'limits': 'Interim all-state snapshot, before publication; 14818 returned file records omit patch text and PR 1151 hit the 3000-file endpoint limit. Missing patches, unpublished work, terminology differences and subsequent changes can hide overlap.', 'semantic_review': 'Read bodies and available changed-file patches for new 2878-2881 and changed-head 2843. No matching scoped question found, subject to stated limits.'}, 'final_live_refresh': {'checked_at_utc': '2026-11-04 19:40 UTC', 'authenticated_login': 'thegeronimo', 'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390', 'current_all_state_count': 2849, 'current_open': 233, 'current_closed_including_merged': 2616, 'previously_observed_absent_count': 32, 'previously_observed_absent_prs': [55, 88, 313, 526, 631, 692, 1059, 1718, 1748, 1804, 1851, 1893, 2262, 2294, 2300, 2308, 2340, 2355, 2385, 2414, 2428, 2476, 2497, 2587, 2599, 2611, 2816, 2843, 2852, 2854, 2857, 2877], 'union_count': 2881, 'new_prs_since_previous_snapshot': [2882, 2883, 2884], 'changed_current_head_or_base': [], 'open_issues_excluding_pulls': 0, 'current_pull_list_sha256': '03b33fe938482a58e28bf23133072c02da98aaeeb80f6af99dde182b9beeb349', 'historical_pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'new_file_response_sha256': {'2882': 'f01f0cc9b574165902e921adc204e20e5ed52391682a4b6ad50577d0c28139cb', '2883': '62147ac233c07815ca31198c3f9995af5a44565ba6d0240d5109e43c0343e814', '2884': 'fe3bc6e0036e4af2e8690ffc9d55aa1966218d7beb550287488284d4beeced81'}, 'file_records_in_union_last_observed': 57391, 'file_records_without_patch_in_union_last_observed': 14819, 'limits': '32 previously observed pull requests are absent from the current listing; selected direct lookups returned HTTP 404. Historical metadata and last-observed file responses are retained; disappearance cause and later changes are unknown. The union includes them for overlap review. File API omitted 14819 last-observed patches and PR 1151 reached the 3000-file cap; alternate terminology, missing patches, unpublished work and subsequent changes limit conclusions.', 'new_pr_review': 'Read metadata and all available changed-file patches for #2882-#2884; #2883 implements the previously credited #974 packed permit capacity/CAS primitive and explicitly leaves provider/lifecycle behavior open. This is related context to #65, not its registry reuse/pruning claim. #2882 and #2884 concern unrelated newline control and allocator callers.'}}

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
