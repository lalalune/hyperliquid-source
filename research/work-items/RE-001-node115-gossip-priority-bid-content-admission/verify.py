#!/usr/bin/env python3
"""Authenticate node115 gossip-priority-bid-content-admission; static reads only, no capture execution."""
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
BODIES = {'content_visitor': (33918016, 33921446, 17633272, 'ea2f7ed4855b1425631af5fb472dda17a4730b9f246efe7a7bdd4a48ee7b50bc'), 'slot_integer_context': (33487392, 33487746, 17616732, '91f3a3d376e8dfc55e7b488a52d011916173acc6d98686be903249fc531521d9'), 'gas_integer_context': (33488368, 33488722, 17616848, '49a8a4cdaef760bd6f79a292099a4976c2698ee69c732c1d12dd26c5e05de3a3'), 'optional_gas': (33606368, 33606701, 17626780, '0f4a66b496f4df1d70b6622122bddbf7155c54fb1edaf958a36688d3a11108a9'), 'ip_newtype_context': (34729856, 34730256, 17649024, 'df838ffdf520a7c1bd5bf924ef28f9cd4b775d19f0470ffba0b21239506f78d8'), 'ip_string_context': (33611552, 33611953, 17627664, '8c4e60500d1c2cf6038a268ca99e0a98a9b2d0ce7a515d1c07b74464e299b5f3'), 'byte_key_context': (42517104, 42517371, 18166340, '2e05b0717aeca7c0f37928a3d68e55b58e788c22f5cef2143c17c377ee365ae0'), 'map_finish_context': (35516224, 35516382, 17682428, 'adf9aa25b14f2f894899531c65c9ae44de9d6d18b5f178cefd59138401d7ea48')}
SLOTS = {105035848: 6188266, 105112072: 6286231, 105777424: 96816176, 105120200: 6288581, 105772192: 104193584, 105038256: 4471974, 105772912: 23595984, 105772224: 23596203, 105774248: 23598560, 105772184: 21095012, 105772160: 104159280, 105772608: 21088768, 105037976: 4471974, 105772320: 23600544}
SUPPORT = {}
LITERALS = {'source_0x443ca6': (4471974, b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde/src/private/de.rs'), 'location_0x642c1b0': (105038264, b'=\x00\x00\x00\x00\x00\x00\x00\xb4\x06\x00\x00\x1f\x00\x00\x00'), 'location_0x642c098': (105037984, b'=\x00\x00\x00\x00\x00\x00\x00^\x06\x00\x00\x15\x00\x00\x00'), 'key_dispatch': (6148408, b'\x15\xbd\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01\xf9\xbd\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01\x1d\xc1\xa7\x01 \xbe\xa7\x01`\xbd\xa7\x01\xc0\xbd\xa7\x01\xb1\xbd\xa7\x01'), 'slot_integer_dispatch': (6142204, b'KA\xa1\x01\xc8A\xa1\x01\x8bA\xa1\x01\x90A\xa1\x01TA\xa1\x01\xceA\xa1\x01\xfeA\xa1\x01\x96A\xa1\x01'), 'gas_integer_dispatch': (6142268, b'\xdbD\xa1\x01XE\xa1\x01\x1bE\xa1\x01 E\xa1\x01\xe4D\xa1\x01^E\xa1\x01\x8eE\xa1\x01&E\xa1\x01'), 'string_dispatch': (6142472, b'J%\xa3\x01\xba%\xa3\x01_%\xa3\x01\x83%\xa3\x01'), 'slot_name': (6188252, b'slotId'), 'ip_name': (6188258, b'ip'), 'gas_name': (6188260, b'maxGas'), 'type_name': (6188266, b'struct GossipPriorityBidAction with 3 elements'), 'key_slot_comparison': (6288581, b'slotId'), 'key_ip_comparison': (6288587, b'ip'), 'key_gas_comparison': (6286596, b'maxGas'), 'literal_context_0x5e6ce2': (6188258, b'ipmaxGasstruct GossipPriorityBidAction with 3 elementsisBuyszreduceOnlyretraceme'), 'literal_context_0x5e6cdc': (6188252, b'slotIdipmaxGasstruct GossipPriorityBidAction with 3 elementsisBuyszreduceOnlyret'), 'literal_context_0x5e6ce4': (6188260, b'maxGasstruct GossipPriorityBidAction with 3 elementsisBuyszreduceOnlyretracement')}
IMPORTS = {105772296: (7, 'memcpy')}
INCOMING = {'content_visitor': [], 'slot_integer_context': [], 'gas_integer_context': [], 'optional_gas': [], 'ip_newtype_context': [], 'ip_string_context': [], 'byte_key_context': [], 'map_finish_context': []}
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
            row['scope'] = 'GossipPriorityBidAction Content visitor requires exactly three positional elements even when maxGas is None, while map omission of maxGas defaults None. Named map schema and duplicate rejection are credited prior context. New combined node115 admission evidence closes sequence arity, supported numeric key indices, required-field and first-error precedence at decoded Content/helper boundaries. No direct JSON/MessagePack byte parsing, wire cursor, handler admission or allocator behavior is claimed.'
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


EXPECTED_FINAL_PACKAGING_LOG_EXACT = ['COMMAND: make catalogue-check', 'python3 tools/catalogue.py --check', 'Catalogue and progress tables match pinned inputs.', 'EXIT: 0', 'COMMAND: /private/tmp/hl-review1303-venv/bin/python tools/verify_packets.py', 'Verified 559 evidence-packet manifests and 7189 entries (0 grandfathered rows reference no committed file).', 'EXIT: 0', 'COMMAND: git diff --cached --check', 'EXIT: 0']

def final_packaging_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FINAL_PACKAGING_LOG_EXACT else 'final-packaging.log'

EXPECTED_COMMON_INPUTS_JSON_EXACT = {'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'method': 'SHA-256 of every base-tracked regular file in base and each prepared worktree, including materialized LFS inputs and generated inventory outputs. Submodule commit identities separately verified by make verify. New packet and test paths are excluded by construction. Generated README.md, docs/PROGRESS.md, docs/COMPONENTS.md and docs/assets/research-progress.svg are excluded and validated separately by catalogue-check.', 'regular_files_compared': 8631, 'bytes_per_worktree': 324894831, 'worktrees': 12, 'manifest_sha256': '5d37f8d785c50a6b367b2033d834cc28459f5ceb62bff1eb070b63afc950c0cf', 'mismatches': []}

def common_inputs_json_exact_mismatch(value):
    return None if value == EXPECTED_COMMON_INPUTS_JSON_EXACT else 'common-inputs.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if final_packaging_log_exact_mismatch(open(_exact_dir / 'final-packaging.log').read().splitlines()):
        raise AssertionError('final-packaging.log exact mismatch')
    if common_inputs_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'common-inputs.json'))):
        raise AssertionError('common-inputs.json exact mismatch')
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
