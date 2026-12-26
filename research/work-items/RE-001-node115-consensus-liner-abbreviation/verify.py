#!/usr/bin/env python3
"""Authenticate node115 consensus-liner abbreviation; static reads only, no capture execution."""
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
BODIES = {'abbreviation': (82608112, 82608487, 19948780, '8a6fe8f7736c3f04b5c0248f092bde36203b59eaf69339f324760229e282cf5a'), 'slice_callback': (90268448, 90268467, 16284172, '560f16b6305b72d04e99faa3ad62d0b35c063625ab2b7cb018223b32412bd4fc')}
SLOTS = {105503944: 4439725, 105503968: 4439725, 105772776: 21095328, 105772192: 104193584, 105772656: 23594688, 105772832: 23591536}
SUPPORT = {}
LITERALS = {'source_path': (4439725, b'node/src/consensus/liner.rs'), 'compact_format_descriptor': (4414812, b'\xc0\x02..\xc0\x00'), 'location_649dcc8': (105503952, b'\x1b\x00\x00\x00\x00\x00\x00\x00\r\x01\x00\x00!\x00\x00\x00'), 'location_649dce0': (105503976, b'\x1b\x00\x00\x00\x00\x00\x00\x00\r\x01\x00\x002\x00\x00\x00')}
IMPORTS = {}
INCOMING = {'abbreviation': []}
# Image/export helpers adapted from MIT-authored packets #2111, #2141 and #2154.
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
            row['scope'] = 'complete export; selector/ownership requests in abbreviation, callback ABI only in slice_callback; downstream formatting and allocator behavior remain premises'
            for va, raw, asm in decoded:
                branch = re.match(r'j\w+\s+([0-9a-f]+)\s', asm)
                if branch:
                    require(int(branch[1], 16) in starts, 'local branch outside decoded FDE')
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


EXPECTED_VALIDATION_EXACT = {'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'baseline': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 76, 'reported_cases': 382, 'skips': 3, 'provenance': 'Reused the prior contribution’s completed baseline run from this exact unchanged commit, same native tools and Python environment; fresh make doctor verify also passed in this worktree before research. No new baseline full-suite run claimed.', 'log': 'baseline.log.gz'}, 'contribution_checks': {'command': 'make doctor verify test catalogue-check reproduce', 'exit_code': 0, 'code_commit': 'e70235e7ea0a2c2e173e659650e2186469548b52', 'test_modules': 77, 'reported_cases': 386, 'skips': 3, 'log': 'validation.log.gz', 'uncompressed_log_sha256': '9578ad518b09712c52e6f46bdaa9b006e85ed7bb1c5ce4b5c90ebc7a5560c4ba', 'focused_test': '4 tests passed independently before the full suite; all 4 also passed inside it.', 'packet_checks': {'native_bodies': 2, 'body_bytes': 394, 'instructions': 110, 'deep_corruption_rejections': 25, 'semantic_byte_counterfacts': 7}, 'metadata_after_test': 'PR census and validation reports finalized after this immutable code run; final manifest/catalogue verification performed separately.'}, 'capture_executed_or_emulated': False, 'hosted_ci': 'not yet observed', 'container_validation': 'not performed', 'progress_gates': 'unchanged', 'documented_skips': ['Pinned official libcore archive not supplied (HL_RE014_LIBCORE).', 'Nonce-ring test requires explicit Rust compiler and Capstone 5.0.6; host static checker uses Capstone 5.0.7.', 'Native JDK does not have a separate nested JRE.']}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_RELATIONS_EXACT = {'actual_byte_counterfacts': [{'after': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 16}, 'before': {'bytes': 20, 'route': 'transfer'}, 'name': 'minimum length', 'original_byte': '15', 'rejection': 'instruction obligation: admission', 'replacement_byte': '14', 'va': '0x4ec8003'}, {'after': {'bytes': 27, 'route': 'transfer'}, 'before': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'name': 'lowercase prefix', 'original_byte': '78', 'rejection': 'instruction obligation: admission', 'replacement_byte': '58', 'va': '0x4ec800e'}, {'after': {'prefix_end': 5, 'prefix_hex': '3078616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'before': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'name': 'six-byte prefix budget', 'original_byte': '06', 'rejection': 'instruction obligation: prefix_candidates', 'replacement_byte': '05', 'va': '0x4ec802e'}, {'after': {'prefix_end': 5, 'prefix_hex': '3078616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'before': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'name': 'signed prefix boundary', 'original_byte': '7f', 'rejection': 'instruction obligation: prefix_candidates', 'replacement_byte': '77', 'va': '0x4ec8036'}, {'after': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '6161616161', 'suffix_start': 22}, 'before': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'name': 'four-byte suffix budget', 'original_byte': 'fc', 'rejection': 'instruction obligation: suffix_candidates', 'replacement_byte': 'fb', 'va': '0x4ec8077'}, {'after': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '616161', 'suffix_start': 24}, 'before': {'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, 'name': 'signed suffix boundary', 'original_byte': '7e', 'rejection': 'instruction obligation: suffix_candidates', 'replacement_byte': '72', 'va': '0x4ec8072'}, {'after': False, 'before': True, 'name': 'nonzero capacity release', 'original_byte': '74', 'rejection': 'instruction obligation: normal_release_request', 'replacement_byte': '75', 'va': '0x4ec8120'}], 'admission_cases': 156, 'byte_predicates': 256, 'examples': [{'byte_length': 20, 'bytes': 20, 'input': '0xaaaaaaaaaaaaaaaaaa', 'route': 'transfer'}, {'byte_length': 21, 'input': '0xaaaaaaaaaaaaaaaaaaa', 'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 17}, {'byte_length': 27, 'bytes': 27, 'input': '0Xaaaaaaaaaaaaaaaaaaaaaaaaa', 'route': 'transfer'}, {'byte_length': 35, 'bytes': 35, 'input': 'validator-aaaaaaaaaaaaaaaaaaaaaaaaa', 'route': 'transfer'}, {'byte_length': 27, 'input': '0xzzzzzzzzzzzzzzzzzzzzzzzzz', 'prefix_end': 6, 'prefix_hex': '30787a7a7a7a', 'route': 'format_request', 'suffix_hex': '7a7a7a7a', 'suffix_start': 23}, {'byte_length': 25, 'input': '0xabcéaaaaaaaaaaaaaaaaaa', 'prefix_end': 5, 'prefix_hex': '3078616263', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 21}, {'byte_length': 26, 'input': '0xabc€aaaaaaaaaaaaaaaaaa', 'prefix_end': 5, 'prefix_hex': '3078616263', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 22}, {'byte_length': 27, 'input': '0xabc😀aaaaaaaaaaaaaaaaaa', 'prefix_end': 5, 'prefix_hex': '3078616263', 'route': 'format_request', 'suffix_hex': '61616161', 'suffix_start': 23}, {'byte_length': 24, 'input': '0xaaaaaaaaaaaaaaaaaa€x', 'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': 'e282ac78', 'suffix_start': 20}, {'byte_length': 25, 'input': '0xaaaaaaaaaaaaaaaaaa😀x', 'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': '78', 'suffix_start': 24}, {'byte_length': 24, 'input': '0xaaaaaaaaaaaaaaaaaa😀', 'prefix_end': 6, 'prefix_hex': '307861616161', 'route': 'format_request', 'suffix_hex': 'f09f9880', 'suffix_start': 20}, {'byte_length': 27, 'input': '0x\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', 'prefix_end': 6, 'prefix_hex': '307800000000', 'route': 'format_request', 'suffix_hex': '00000000', 'suffix_start': 23}], 'parameters': {'first_prefix_condition': 127, 'first_suffix_condition': 126, 'minimum_length': 21, 'prefix_cut': 6, 'prefix_word': 30768, 'release_condition': 116, 'suffix_distance': 4}, 'scalar_endpoint_cases': 420, 'schema': 1, 'scope': 'Static branch algebra and independent Unicode boundary reference, not native execution or full formatting equivalence.', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'width_compositions': 16384}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch(__import__('json').loads((_packet / 'validation.json').read_text())):
        raise SystemExit('validation.json exact mismatch')
    if relations_exact_mismatch(__import__('json').loads((_packet / 'relations.json').read_text())):
        raise SystemExit('relations.json exact mismatch')

def main():
    _exact_packet_check()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    data = TARGET.read_bytes()
    result = build(data)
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
