#!/usr/bin/env python3
"""Authenticate node115 mempool-two-set-admission; static reads only, no capture execution."""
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
BODIES = {'admission': (91996112, 91996748, 16320068, 'a61f66e9c84dd5d08a8a8711a6a325b083411f7ea8ac619921da19d8671a2a85'), 'caller_context': (48341280, 48346527, 18555724, '40282b49798c2fd0485e4bd4b0ff9a4603bb0efc433733e94c510f3974d8bcdf')}
SLOTS = {105809544: 91996112, 105775432: 97364240, 105775440: 97365312, 105794744: 94955456, 105777552: 23238288, 105779072: 22308208, 105775136: 21773104, 105779080: 105905744, 105772192: 104193584, 105192448: 4519578, 105841088: 22449632, 104850040: 4514591, 105773552: 97025360, 105772224: 23596203}
SUPPORT = {}
LITERALS = {'source_0x44f69a': (4519578, b'node/src/consensus/mempool.rs'), 'location_0x6451c00': (105192456, b'\x1d\x00\x00\x00\x00\x00\x00\x00R\x01\x00\x00 \x00\x00\x00'), 'source_0x44e31f': (4514591, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs'), 'location_0x63fe278': (104850048, b'L\x00\x00\x00\x00\x00\x00\x00\xdb\x00\x00\x00\x14\x00\x00\x00'), 'literal_context_0x6172e3': (6386403, b'add_txokRegisteredNotNewEquivocationn_bytesweightCertifiedTwoChainCommitBlockVot'), 'literal_context_0x6172e9': (6386409, b'okRegisteredNotNewEquivocationn_bytesweightCertifiedTwoChainCommitBlockVoteTxVot'), 'literal_context_0x61715a': (6386010, b'errstore_block unknown tx hashescommittedblock hashestx hashescommitted block si')}
IMPORTS = {105773904: (12, 'memcmp'), 105772296: (7, 'memcpy')}
INCOMING = {'admission': [105809544], 'caller_context': []}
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
            row['scope'] = 'Mempool admission allows a nonempty all-raw-dc action list with matching supplied qwords when a configuration byte is zero. Otherwise primary 20-byte-set membership succeeds, while secondary membership succeeds only for a nonempty list satisfying an exact raw-selector and subtype predicate. Missing or disallowed input returns raw26 with key and hash; success writes raw2e. The raw contract and caller ordering are closed, while authority meanings, set population, cryptographic validation and complete transaction acceptance remain unresolved.'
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


EXPECTED_OBLIGATIONS_EXACT = {'caller-admission-result-before-insertion': {'bytes': '498db700030000488dbc24b0010000488d9424b0000000488d8c2490020000ff15fcd86c0380bc24b00100002e4c8b6c24280f855d010000488b8424d0020000', 'end': '0x2e1ada7', 'va': '0x2e1ad67'}, 'nonempty-all-matching-raw-dc-bypass': {'bytes': '4989d0807e3800753f4c8b49104d85c97436488b4630488b51084d69c968010000904d85c90f842e020000817a10dc00000075144981c198feffff48394238488d926801000074da', 'end': '0x57bc026', 'va': '0x57bbfde'}, 'nonempty-secondary-all-action-policy': {'bytes': '488b442420488b48104885c9744f488b40084869c96801000031d2be14000000eb140f1f8400000000004881c2680100004839d17456488b7c10104881ef86000000480f42fe448d47aa4183f80272da4883ff3c7507807c10180274cd', 'end': '0x57bc203', 'va': '0x57bc1a6'}, 'primary-found-success-before-secondary': {'bytes': '4d85ed743b488d6e14ba140000004c89e741ffd748984885c00f98c10f9fc028c848ffc34983c5ec4889ee3c0174d10fb6c085c00f8478010000eb090f1f4000488b5c24084983ee01488b4c2410720d488b8cd9e8000000e97bffffff', 'end': '0x57bc0dd', 'va': '0x57bc080'}, 'primary-twenty-byte-key-search': {'bytes': '4c8d612048893424488b0e4885c90f8494000000488b04244c8b70084c8b3df83ad200488d710848894c24100fb781e600000048894424088d0485000000004c8d2c80', 'end': '0x57bc078', 'va': '0x57bc035'}, 'reject-carrier-and-single-byte-success': {'bytes': '418b4c2410488b442418894811410f1004240f114001c60026488b4c24280f10010f1049100f1140150f114825eb0b488b7c2418c6072e4889f84883c4485b415c415d415e415f5dc3', 'end': '0x57bc24c', 'va': '0x57bc203'}, 'secondary-found-before-action-policy': {'bytes': '4885ed743b4c8d7614ba140000004c89ef41ffd748984885c00f98c10f9fc028c848ffc34883c5ec4c89f63c0174d10fb6c085c07430eb0c0f1f840000000000488b1c24488b4424084883e801488b4c2410726f4889442408488b8cd9e8000000e970ffffff', 'end': '0x57bc1a6', 'va': '0x57bc140'}, 'secondary-key-and-search': {'bytes': '418b44241089442440410f1004240f29442430488b0424488b48184885c90f8402010000488b402048894424084c8d6c24304c8b3d3a3ad200488d710848894c24100fb781e6000000488904248d048500000000488d2c8048c7c3ffffffff0f1f4000', 'end': '0x57bc140', 'va': '0x57bc0dd'}}

def obligations_exact_mismatch(value):
    return None if value == EXPECTED_OBLIGATIONS_EXACT else 'obligations.json'

EXPECTED_CONTROLS_EXACT = {'rejected': [{'control': 'instruction caller-admission-result-before-insertion', 'file_offset': '0x2e19da6', 'rejection': 'instruction obligation: caller-admission-result-before-insertion'}, {'control': 'instruction nonempty-all-matching-raw-dc-bypass', 'file_offset': '0x57bb025', 'rejection': 'instruction obligation: nonempty-all-matching-raw-dc-bypass'}, {'control': 'instruction nonempty-secondary-all-action-policy', 'file_offset': '0x57bb202', 'rejection': 'instruction obligation: nonempty-secondary-all-action-policy'}, {'control': 'instruction primary-found-success-before-secondary', 'file_offset': '0x57bb0dc', 'rejection': 'instruction obligation: primary-found-success-before-secondary'}, {'control': 'instruction primary-twenty-byte-key-search', 'file_offset': '0x57bb077', 'rejection': 'instruction obligation: primary-twenty-byte-key-search'}, {'control': 'instruction reject-carrier-and-single-byte-success', 'file_offset': '0x57bb24b', 'rejection': 'instruction obligation: reject-carrier-and-single-byte-success'}, {'control': 'instruction secondary-found-before-action-policy', 'file_offset': '0x57bb1a5', 'rejection': 'instruction obligation: secondary-found-before-action-policy'}, {'control': 'instruction secondary-key-and-search', 'file_offset': '0x57bb13f', 'rejection': 'instruction obligation: secondary-key-and-search'}, {'control': 'relative 0x64e8688', 'file_offset': '0x14f9e0', 'rejection': 'RELATIVE binding: 0x64e8688'}, {'control': 'relative 0x64e0148', 'file_offset': '0x136d98', 'rejection': 'RELATIVE binding: 0x64e0148'}, {'control': 'relative 0x64e0150', 'file_offset': '0x136db0', 'rejection': 'RELATIVE binding: 0x64e0150'}, {'control': 'relative 0x64e4cb8', 'file_offset': '0x144c88', 'rejection': 'RELATIVE binding: 0x64e4cb8'}, {'control': 'relative 0x64e0990', 'file_offset': '0x138520', 'rejection': 'RELATIVE binding: 0x64e0990'}, {'control': 'relative 0x64e0f80', 'file_offset': '0x1396d8', 'rejection': 'RELATIVE binding: 0x64e0f80'}, {'control': 'relative 0x64e0020', 'file_offset': '0x136af8', 'rejection': 'RELATIVE binding: 0x64e0020'}, {'control': 'relative 0x64e0f88', 'file_offset': '0x1396f0', 'rejection': 'RELATIVE binding: 0x64e0f88'}, {'control': 'relative 0x64df4a0', 'file_offset': '0x1349c8', 'rejection': 'RELATIVE binding: 0x64df4a0'}, {'control': 'relative 0x6451c00', 'file_offset': '0x77fe0', 'rejection': 'RELATIVE binding: 0x6451c00'}, {'control': 'relative 0x64f01c0', 'file_offset': '0x15fbc8', 'rejection': 'RELATIVE binding: 0x64f01c0'}, {'control': 'relative 0x63fe278', 'file_offset': '0x14ef0', 'rejection': 'RELATIVE binding: 0x63fe278'}, {'control': 'relative 0x64df9f0', 'file_offset': '0x135958', 'rejection': 'RELATIVE binding: 0x64df9f0'}, {'control': 'relative 0x64df4c0', 'file_offset': '0x134a28', 'rejection': 'RELATIVE binding: 0x64df4c0'}, {'control': 'literal source_0x44f69a', 'file_offset': '0x44f69a', 'rejection': 'literal binding: source_0x44f69a'}, {'control': 'literal location_0x6451c00', 'file_offset': '0x644fc08', 'rejection': 'literal binding: location_0x6451c00'}, {'control': 'literal source_0x44e31f', 'file_offset': '0x44e31f', 'rejection': 'literal binding: source_0x44e31f'}, {'control': 'literal location_0x63fe278', 'file_offset': '0x63fc280', 'rejection': 'literal binding: location_0x63fe278'}, {'control': 'literal literal_context_0x6172e3', 'file_offset': '0x6172e3', 'rejection': 'literal binding: literal_context_0x6172e3'}, {'control': 'literal literal_context_0x6172e9', 'file_offset': '0x6172e9', 'rejection': 'literal binding: literal_context_0x6172e3'}, {'control': 'literal literal_context_0x61715a', 'file_offset': '0x61715a', 'rejection': 'literal binding: literal_context_0x61715a'}, {'control': 'FDE range admission', 'file_offset': '0xf90650', 'rejection': 'FDE binding: admission'}, {'control': 'FDE range caller_context', 'file_offset': '0x11b2358', 'rejection': 'FDE binding: caller_context'}, {'control': 'import relocation kind memcmp', 'file_offset': '0x163a30', 'rejection': 'GLOB_DAT binding: memcmp'}, {'control': 'import symbol index memcmp', 'file_offset': '0x163a34', 'rejection': 'GLOB_DAT binding: memcmp'}, {'control': 'import symbol name offset memcmp', 'file_offset': '0x460', 'rejection': 'undefined dynamic function: memcmp'}, {'control': 'import symbol text memcmp', 'file_offset': '0x3b88', 'rejection': 'undefined dynamic function: memcmp'}, {'control': 'import relocation kind memcpy', 'file_offset': '0x1639b8', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol index memcpy', 'file_offset': '0x1639bc', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol name offset memcpy', 'file_offset': '0x3e8', 'rejection': 'undefined dynamic function: memcpy'}, {'control': 'import symbol text memcpy', 'file_offset': '0x3b66', 'rejection': 'undefined dynamic function: memcpy'}], 'survived': [], 'whole_image_body_and_export_guards_bypassed': True}

def controls_exact_mismatch(value):
    return None if value == EXPECTED_CONTROLS_EXACT else 'controls.json'

EXPECTED_RELATIONS_EXACT = {'counterfactuals': [{'after': [38, 'reject'], 'before': [46, 'bypass'], 'byte': 221, 'inputs': [0, 7, [[220, 7, 0]], False, False], 'va': '0x57bc00c'}, {'after': [38, 'reject'], 'before': [46, 'secondary'], 'byte': 1, 'inputs': [1, 7, [[221, 7, 0]], False, True], 'va': '0x57bc1f3'}, {'after': [38, 'reject'], 'before': [46, 'secondary'], 'byte': 3, 'inputs': [1, 7, [[194, 7, 2]], False, True], 'va': '0x57bc200'}], 'decision_cases': 1168, 'limits': 'This is a raw predicate over valid supplied vector extents and abstract membership outcomes. Noncanonical tag examples distinguish instruction widths; they do not broaden any source enum or prove constructible transactions. Generic B-tree mechanics, set population, trust or system authority, cryptographic checks and full mempool acceptance are unresolved. No captured code is executed or emulated.', 'native_operands': {'adjustment': 134, 'bypass_tag': 220, 'pair_start': 86, 'pair_width': 2, 'reject': 38, 'special_adjusted': 60, 'special_subtype': 2, 'success': 46, 'underflow_value': 20}, 'selector_cases': 132096}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

EXPECTED_VALIDATION_EXACT = {'status': 'complete: focused, shared full suite, branch integrity and final packaging verified', 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'full_fdes': 2, 'measured_bytes': 5883, 'instructions': 1085, 'deep_controls_rejected': 39, 'deep_controls_survived': 0, 'relation_case_counts': {'decision_cases': 1168, 'selector_cases': 132096}, 'counterfactuals': 3, 'focused_command': 'python3 -m unittest discover -s tests -p test_node115_mempool_two_set_admission.py -v', 'focused_tests': 4, 'focused_exit': 0, 'tool_versions': {'python': '3.14.7', 'capstone': '5.0.7', 'pytest': '9.0.2', 'gnu_objdump': 'GNU Binutils 2.47.20260726', 'llvm_objdump': 'LLVM 18.1.4'}, 'captured_code_executed_or_emulated': False, 'hosted_ci_claimed': False, 'final_independent_integrity': {'command': ['make', 'doctor', 'verify', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T19:37:20.739556+00:00', 'finished_at': '2026-11-04T19:37:49.672187+00:00', 'exit_code': 0, 'manifest_recheck_command': ['/private/tmp/hl-review1303-venv/bin/python', '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_verify_packets.py', '-v'], 'manifest_recheck_tests': 12, 'manifest_recheck_exit': 0}, 'logs': {'final-integrity.log': {'source_sha256': '15b7857d896f86e6fee1e82f9704f91fb654b1c05d657813a35a158b938055b3', 'retained_sha256': '15b7857d896f86e6fee1e82f9704f91fb654b1c05d657813a35a158b938055b3', 'normalization': 'strip trailing horizontal whitespace; preserve line sequence'}, 'base-full-suite.log.bz2': {'source_sha256': '5e6ef1bf4deb759c81c924c4cc5f0082be25a88fa738f6c1b9d5040300cc9917', 'retained_sha256': '6bf045293e4794e784e816a60fbff9c8a05e2f98bad7f221e9f6beeb984f6738', 'compression': 'bzip2', 'normalization': 'none'}, 'shared-full-suite.log.bz2': {'source_sha256': '9ec3b97155139c8ebf15060734af8d1cb0c0f04c72e0e94465c82835849f925e', 'retained_sha256': '93eb33785848d8bbfcfc093b9dde5e2562953d50dfa92ecb1d9eaea722f0975f', 'compression': 'bzip2', 'normalization': 'none'}, 'initial-interrupted-lfs-setup.log.bz2': {'source_sha256': '1456d8c422c9ecc5b574139d1aace0f5d1d4224ef57d223f2c82f80ab7834ce2', 'retained_sha256': '16afa5d4105f7768ccc805f2c9b33d78639ee2a5828cecb477ee3f8183c45226', 'compression': 'bzip2', 'normalization': 'none'}, 'common-inputs.sha256.bz2': {'source_sha256': '5d37f8d785c50a6b367b2033d834cc28459f5ceb62bff1eb070b63afc950c0cf', 'retained_sha256': 'b0341d238605fbc1c27ea1ca62fa5b9a3487739c805a93219aeb9fe15e8a851d', 'compression': 'bzip2', 'normalization': 'none'}, 'pr-census.json.bz2': {'source_sha256': 'c76bd814f15f9afe6137cf0d4b27b85e0e7010217c3c2d9dd5c4ddbc7e2f3d12', 'retained_sha256': 'c380fb70fa6d89161cc2db2bef3300534c10801959287ede07a22e5adc0b57cc', 'compression': 'bzip2', 'normalization': 'none'}, 'final-packaging.log': {'source_sha256': '1ec9e2924292e30bfc1ab9806645b6c166a9cf1e2131383a9f8c91d1a2517a33', 'retained_sha256': '1ec9e2924292e30bfc1ab9806645b6c166a9cf1e2131383a9f8c91d1a2517a33', 'normalization': 'none'}}, 'base_validation': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'base': '05bc2de303c05525b71e7e257426e741bc66a390', 'working_directory': 'hydrated checkout of the base with pinned inputs', 'exit_code': 2, 'test_files_attempted': 583, 'test_files_failed': 0, 'doctor': 'passed', 'verify': 'passed', 'catalogue-check': 'failed: pre-existing stale README.md inventory count', 'reproduce': 'passed', 'log_sha256': '5e6ef1bf4deb759c81c924c4cc5f0082be25a88fa738f6c1b9d5040300cc9917', 'recorded_at': '2026-11-04T19:08:02.029801+00:00', 'timing_note': 'The original command did not retain start/end timestamps; none are inferred.'}, 'common_suite': {'command': ['make', '-k', 'doctor', 'verify', 'test', 'catalogue-check', 'reproduce'], 'started_at': '2026-11-04T18:36:47.773911+00:00', 'finished_at': '2026-11-04T19:40:50.220425+00:00', 'elapsed_seconds': 3842.364782957826, 'exit_code': 0, 'test_files_attempted': 584, 'test_files_failed': 0, 'source_branch': 'feature/node115-outcome-dual-fraction-scales', 'existing_test_files': 583, 'added_test_file': 'test_node115_outcome_dual_fraction_scales.py'}, 'shared_result_reuse': 'The complete suite ran once on branch61, with all 583 base test files and its new packet test file passing. All 8,631 base-tracked regular files (324,894,831 bytes per worktree) were SHA-256 identical in the base and all 15 prepared branches. Generated catalogue documents are excluded from that comparison and checked independently. Each branch has its own four focused tests and independent doctor, verify, catalogue-check, reproduce and manifest tests. This is not a claim of 15 separate full-suite runs.', 'initial_interrupted_attempt': {'branch': 'feature/node115-outcome-dual-fraction-scales', 'exit_code': 130, 'cause': 'The first after-change run was intentionally interrupted after discovering unmaterialized historical LFS research logs. Inputs were hydrated and the full command rerun to completion.', 'counts_as_passing_validation': False}, 'packaged_at': '2026-11-04T19:41:18.764985+00:00', 'final_packaging': {'commands': [['make', 'catalogue-check'], ['/private/tmp/hl-review1303-venv/bin/python', 'tools/verify_packets.py'], ['git', 'diff', '--cached', '--check']], 'started_at': '2026-11-04T19:46:03.883549+00:00', 'finished_at': '2026-11-04T19:46:23.791135+00:00', 'exit_codes': [0, 0, 0]}}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_SCOPE_AUDIT_EXACT = {'scope': 'Node115 mempool admission helper 0x57bbfd0 and its caller boundary: a config-gated nonempty all-action low-dword 0xdc and qword-match bypass; otherwise primary-set membership succeeds, or secondary-set membership requires a nonempty all-allowed action list. Secondary selection subtracts 0x86 as u64 with underflow fallback 0x14; its pair test is 32-bit, while its 0x3c/subtype-2 test compares the full adjusted qword. Success writes byte 0x2e; rejection writes 0x26 plus supplied key/hash. No public action, trust or security meaning is inferred.', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'candidate_owner_fde_start_va': '0x57bbfd0', 'candidate_interval': ['0x57bbfd0'], 'snapshot': {'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390', 'all_state_pr_count': 2874, 'open': 232, 'closed_including_merged': 2642, 'changed_file_records_returned': 57285, 'file_records_without_patch': 14816, 'pull_list_sha256': '01bbbbcdac7ee9a9398655c8d9d84cf4979c208f3ecc30ea8e55b8fa6e93be7e', 'audit_sha256': 'e37559fe2bfc18c373c06ac639e98ae16448369cc78ad6b27c4096b0335d5383', 'cache_policy': 'Previous file responses reused only when both head and base SHAs and response SHA-256 matched; 23 new PR file lists fetched. PR titles and bodies refreshed.', 'limitations': "File API omitted patches for 14816 records; PR 1151 reached GitHub's 3000-file cap. Previous text cache and new available patches were searched; unreturned patches, inaccessible content, deleted branches, undisclosed work and nonmatching terminology can hide overlap. Numerical address matches across target releases cannot establish identity. This is not proof of global uniqueness."}, 'semantic_searches': [{'corpus': 'all-state PR text and new/updated metadata plus available patches', 'pattern': 'mempool/transaction identity/signer/sender near whitelist/allowlist/exemption; raw action selector and exact helper address; manual review #2632 #2577 #1250 #1260', 'method': 'case-insensitive semantic search and direct related-body review; exact-address occurrence alone is not semantic ownership.'}], 'related_prior_work': [{'pr': 2632, 'scope': 'Node115 mempool add-tx representation hysteresis after this helper returns raw 0x2e; treats helper admission policy as opaque.'}, {'pr': 2577, 'scope': 'Different node115 global-action two-lookup preflight and selectors feeding special/fallback apply.'}, {'pr': 1250, 'scope': 'Node94 signed-action signer classes, vault and multisig checks, a different admission layer.'}, {'pr': 1260, 'scope': 'Node94 VoteGlobal admission, listed sets and stake quorum, different caller and action route.'}, {'pr': 2081, 'scope': 'Node115 found-key mempool conflict exits, not the identity/action preflight.'}], 'finding': 'No matching claim for this bounded question was identified in the available searched history. Omitted patches, the large-PR API cap, alternate terminology, unpublished work and later changes limit this conclusion.', 'limitations': ['Set population, valid enum construction, full vector/memory invariants, generic tree operations, trust meanings and live runtime effects remain unresolved.', 'The all-state search cannot exclude equivalent work in omitted patches, unpublished work, alternate terminology or subsequent changes.'], 'interim_refresh': {'all_state_count': 2878, 'open_count': 236, 'closed_including_merged': 2642, 'new_prs': [2878, 2879, 2880, 2881], 'changed_existing_head_or_base': [2843], 'changed_file_records_returned': 57350, 'file_records_without_patch': 14818, 'open_issues_excluding_pulls': 0, 'pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'changed_file_response_sha256': {'2843': '2d847c582edb8d5becbc8c23446e1eb3148ce0abf1618a0ff38fdb1dea3dbb18', '2878': 'cb3025d55d88b7591ef0f4f649043bef186dce4b554c62e9e8e5d78d4b779fee', '2879': '827a1d9ad8b17ea69561af8bf53df4c7def1def1574a1dc79028ddc48444cf71', '2880': '41f30960984b9e4fb3b036fa917356f8d953a8087aafec0203124a61d0a56b61', '2881': 'b567dda9fdca039b85589da08904f4f0be9e6f1c655ba93af38ae43b188cbe41'}, 'main': '05bc2de303c05525b71e7e257426e741bc66a390', 'authenticated_login': 'thegeronimo', 'limits': 'Interim all-state snapshot, before publication; 14818 returned file records omit patch text and PR 1151 hit the 3000-file endpoint limit. Missing patches, unpublished work, terminology differences and subsequent changes can hide overlap.'}, 'final_interim_refresh': {'all_state_count': 2878, 'open_count': 236, 'closed_including_merged': 2642, 'new_prs': [2878, 2879, 2880, 2881], 'changed_existing_head_or_base': [2843], 'changed_file_records_returned': 57350, 'file_records_without_patch': 14818, 'open_issues_excluding_pulls': 0, 'pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'changed_file_response_sha256': {'2843': '2d847c582edb8d5becbc8c23446e1eb3148ce0abf1618a0ff38fdb1dea3dbb18', '2878': 'cb3025d55d88b7591ef0f4f649043bef186dce4b554c62e9e8e5d78d4b779fee', '2879': '827a1d9ad8b17ea69561af8bf53df4c7def1def1574a1dc79028ddc48444cf71', '2880': '41f30960984b9e4fb3b036fa917356f8d953a8087aafec0203124a61d0a56b61', '2881': 'b567dda9fdca039b85589da08904f4f0be9e6f1c655ba93af38ae43b188cbe41'}, 'main': '05bc2de303c05525b71e7e257426e741bc66a390', 'authenticated_login': 'thegeronimo', 'limits': 'Interim all-state snapshot, before publication; 14818 returned file records omit patch text and PR 1151 hit the 3000-file endpoint limit. Missing patches, unpublished work, terminology differences and subsequent changes can hide overlap.'}, 'final_live_refresh': {'checked_at_utc': '2026-11-04 19:40 UTC', 'authenticated_login': 'thegeronimo', 'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390', 'current_all_state_count': 2849, 'current_open': 233, 'current_closed_including_merged': 2616, 'previously_observed_absent_count': 32, 'previously_observed_absent_prs': [55, 88, 313, 526, 631, 692, 1059, 1718, 1748, 1804, 1851, 1893, 2262, 2294, 2300, 2308, 2340, 2355, 2385, 2414, 2428, 2476, 2497, 2587, 2599, 2611, 2816, 2843, 2852, 2854, 2857, 2877], 'union_count': 2881, 'new_prs_since_previous_snapshot': [2882, 2883, 2884], 'changed_current_head_or_base': [], 'open_issues_excluding_pulls': 0, 'current_pull_list_sha256': '03b33fe938482a58e28bf23133072c02da98aaeeb80f6af99dde182b9beeb349', 'historical_pull_list_sha256': 'ad984cd77d83706cbf8ebfd8e9e37902b7f65a5f8532bba1cb1817336410e931', 'new_file_response_sha256': {'2882': 'f01f0cc9b574165902e921adc204e20e5ed52391682a4b6ad50577d0c28139cb', '2883': '62147ac233c07815ca31198c3f9995af5a44565ba6d0240d5109e43c0343e814', '2884': 'fe3bc6e0036e4af2e8690ffc9d55aa1966218d7beb550287488284d4beeced81'}, 'file_records_in_union_last_observed': 57391, 'file_records_without_patch_in_union_last_observed': 14819, 'limits': '32 previously observed pull requests are absent from the current listing; selected direct lookups returned HTTP 404. Historical metadata and last-observed file responses are retained; disappearance cause and later changes are unknown. The union includes them for overlap review. File API omitted 14819 last-observed patches and PR 1151 reached the 3000-file cap; alternate terminology, missing patches, unpublished work and subsequent changes limit conclusions.', 'new_pr_review': 'Read metadata and all available changed-file patches for #2882-#2884; #2883 implements the previously credited #974 packed permit capacity/CAS primitive and explicitly leaves provider/lifecycle behavior open. This is related context to #65, not its registry reuse/pruning claim. #2882 and #2884 concern unrelated newline control and allocator callers.'}}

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
