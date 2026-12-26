#!/usr/bin/env python3
"""Authenticate node115 transaction-sequence-registration; static reads only, no capture execution."""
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
BODIES = {'worker': (94884736, 94887131, 20620796, '4887f46b2f8782b1e05bc73738c2ad4ca04f23409abf8151eef16689306abd66')}
SLOTS = {105615168: 4402094, 105780064: 23600768, 105780072: 23600736, 105624040: 4414052, 105616680: 4413143, 105776400: 97127712, 105776408: 97423792, 105777552: 23238288, 105772160: 104159280, 105775432: 97364240, 105775440: 97365312, 105615192: 4402094, 105794744: 94955456, 105779064: 23243168, 105777824: 23236816, 105775848: 97103952, 105670216: 4473919, 105776416: 97467280, 105804488: 94958304, 105772176: 21094993, 105772224: 23596203, 105776424: 97464304, 105772192: 104193584, 105615128: 94884736}
SUPPORT = {}
LITERALS = {'source_0x432bae': (4402094, b'node/src/consensus/server.rs'), 'location_0x64b8f40': (105615176, b'\x1c\x00\x00\x00\x00\x00\x00\x00\xa7\x00\x00\x007\x00\x00\x00'), 'source_0x435a64': (4414052, b'net_utils/src/channel.rs'), 'location_0x64bb1e8': (105624048, b'\x18\x00\x00\x00\x00\x00\x00\x00a\x00\x00\x00/\x00\x00\x00'), 'source_0x4356d7': (4413143, b'/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/mpsc/unbounded.rs'), 'location_0x64b9528': (105616688, b'F\x00\x00\x00\x00\x00\x00\x00\xa7\x00\x00\x00/\x00\x00\x00'), 'location_0x64b8f58': (105615200, b'\x1c\x00\x00\x00\x00\x00\x00\x00\xac\x00\x00\x00$\x00\x00\x00'), 'source_0x44443f': (4473919, b'/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/task/coop/mod.rs'), 'location_0x64c6648': (105670224, b'@\x00\x00\x00\x00\x00\x00\x00\x8d\x01\x00\x00\r\x00\x00\x00'), 'registration_label': (9680705, b'tx_hash_to_seq_num insert'), 'literal_context_0x93b741': (9680705, b'tx_hash_to_seq_num insertconsensus forward external txforward_external_txsnode_i')}
IMPORTS = {105772296: (7, 'memcpy')}
INCOMING = {'worker': [105615128]}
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
            row['scope'] = 'Transaction hash-to-sequence registration occurs before saturating sequence increment and either output-channel attempt. Digest internals, map insertion semantics, receive/TLS protocol, channel synchronization and timer interpretation remain unresolved.'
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


EXPECTED_OBLIGATIONS_EXACT = {'digest-boundary': {'bytes': '48c78424400100008800000066c78424480100000100488d7c2470ff15462aa6004c8dbc24500100004c8d742470bae00000004c89ff4c89f6ff15e81da600488d742450ba200000004c89ffff151d2aa600', 'end': '0x5a7d733', 'va': '0x5a7d6e1'}, 'first-channel-after-sequence': {'bytes': 'a8010f858b0000004883f8fe0f846f020000488d4802f0480fb18bc001000075df48c7442470000000004c896c2478488dbb80000000488d742470e880d8d9ff', 'end': '0x5a7d840', 'va': '0x5a7d800'}, 'hash-registration-input': {'bytes': '4c8b3c24498b7f20488d4710498d9fc8000000488d0ddadfebfa48894c247848c78424800000001900000048c7442470000000004883c7384889842450010000488d842430020000488984245801000048899c24600100004c89b42468010000488d0da4b7a300488db4245001000031d2e80d0b4aff', 'end': '0x5a7d7c3', 'va': '0x5a7d74d'}, 'rearm': {'bytes': '4889add00000004c8dbdf8000000c685f8000000004989eee90ffaffff', 'end': '0x5a7da81', 'va': '0x5a7da64'}, 'received-item-admission': {'bytes': '4889e848f7d80f80b8040000488b0c24488b81d8000000488b4008f048ff4810c681f800000001', 'end': '0x5a7d623', 'va': '0x5a7d5fc'}, 'second-channel-payload': {'bytes': '899c245001000048898c24540100004c89ac2460010000498dbe80000000488db42450010000e8d4d2d9ff', 'end': '0x5a7d9dc', 'va': '0x5a7d9b1'}, 'second-channel-time-input': {'bytes': '4c896c24508b44244c89442478488b4424444889442470488d742474488dac24500100004889ef31d2b9801d2c04ff157736a600', 'end': '0x5a7d901', 'va': '0x5a7d8cd'}, 'sequence-saturates-after-registration': {'bytes': '488b0348ffc048c7c1ffffffff480f45c848890bf049ff4500', 'end': '0x5a7d7dc', 'va': '0x5a7d7c3'}, 'shared-input-capture': {'bytes': '48896810488b74241048897018488b542428488950204889442438', 'end': '0x5a7d66f', 'va': '0x5a7d654'}}

def obligations_exact_mismatch(value):
    return None if value == EXPECTED_OBLIGATIONS_EXACT else 'obligations.json'

EXPECTED_CONTROLS_EXACT = {'rejected': [{'control': 'instruction digest-boundary', 'file_offset': '0x5a7c732', 'rejection': 'instruction obligation: digest-boundary'}, {'control': 'instruction first-channel-after-sequence', 'file_offset': '0x5a7c83f', 'rejection': 'instruction obligation: first-channel-after-sequence'}, {'control': 'instruction hash-registration-input', 'file_offset': '0x5a7c7c2', 'rejection': 'instruction obligation: hash-registration-input'}, {'control': 'instruction rearm', 'file_offset': '0x5a7ca80', 'rejection': 'instruction obligation: rearm'}, {'control': 'instruction received-item-admission', 'file_offset': '0x5a7c622', 'rejection': 'instruction obligation: received-item-admission'}, {'control': 'instruction second-channel-payload', 'file_offset': '0x5a7c9db', 'rejection': 'instruction obligation: second-channel-payload'}, {'control': 'instruction second-channel-time-input', 'file_offset': '0x5a7c900', 'rejection': 'instruction obligation: second-channel-time-input'}, {'control': 'instruction sequence-saturates-after-registration', 'file_offset': '0x5a7c7db', 'rejection': 'instruction obligation: sequence-saturates-after-registration'}, {'control': 'instruction shared-input-capture', 'file_offset': '0x5a7c66e', 'rejection': 'instruction obligation: shared-input-capture'}, {'control': 'relative 0x64b8f40', 'file_offset': '0xef620', 'rejection': 'RELATIVE binding: 0x64b8f40'}, {'control': 'relative 0x64e1360', 'file_offset': '0x13a200', 'rejection': 'RELATIVE binding: 0x64e1360'}, {'control': 'relative 0x64e1368', 'file_offset': '0x13a218', 'rejection': 'RELATIVE binding: 0x64e1368'}, {'control': 'relative 0x64bb1e8', 'file_offset': '0xf29f8', 'rejection': 'RELATIVE binding: 0x64bb1e8'}, {'control': 'relative 0x64b9528', 'file_offset': '0xefc08', 'rejection': 'RELATIVE binding: 0x64b9528'}, {'control': 'relative 0x64e0510', 'file_offset': '0x1378f0', 'rejection': 'RELATIVE binding: 0x64e0510'}, {'control': 'relative 0x64e0518', 'file_offset': '0x137908', 'rejection': 'RELATIVE binding: 0x64e0518'}, {'control': 'relative 0x64e0990', 'file_offset': '0x138520', 'rejection': 'RELATIVE binding: 0x64e0990'}, {'control': 'relative 0x64df480', 'file_offset': '0x134968', 'rejection': 'RELATIVE binding: 0x64df480'}, {'control': 'relative 0x64e0148', 'file_offset': '0x136d98', 'rejection': 'RELATIVE binding: 0x64e0148'}, {'control': 'relative 0x64e0150', 'file_offset': '0x136db0', 'rejection': 'RELATIVE binding: 0x64e0150'}, {'control': 'relative 0x64b8f58', 'file_offset': '0xef638', 'rejection': 'RELATIVE binding: 0x64b8f58'}, {'control': 'relative 0x64e4cb8', 'file_offset': '0x144c88', 'rejection': 'RELATIVE binding: 0x64e4cb8'}, {'control': 'relative 0x64e0f78', 'file_offset': '0x1396c0', 'rejection': 'RELATIVE binding: 0x64e0f78'}, {'control': 'relative 0x64e0aa0', 'file_offset': '0x138838', 'rejection': 'RELATIVE binding: 0x64e0aa0'}, {'control': 'relative 0x64e02e8', 'file_offset': '0x137278', 'rejection': 'RELATIVE binding: 0x64e02e8'}, {'control': 'relative 0x64c6648', 'file_offset': '0xff238', 'rejection': 'RELATIVE binding: 0x64c6648'}, {'control': 'relative 0x64e0520', 'file_offset': '0x137920', 'rejection': 'RELATIVE binding: 0x64e0520'}, {'control': 'relative 0x64e72c8', 'file_offset': '0x14beb8', 'rejection': 'RELATIVE binding: 0x64e72c8'}, {'control': 'relative 0x64df490', 'file_offset': '0x134998', 'rejection': 'RELATIVE binding: 0x64df490'}, {'control': 'relative 0x64df4c0', 'file_offset': '0x134a28', 'rejection': 'RELATIVE binding: 0x64df4c0'}, {'control': 'relative 0x64e0528', 'file_offset': '0x137938', 'rejection': 'RELATIVE binding: 0x64e0528'}, {'control': 'relative 0x64df4a0', 'file_offset': '0x1349c8', 'rejection': 'RELATIVE binding: 0x64df4a0'}, {'control': 'relative 0x64b8f18', 'file_offset': '0xef5d8', 'rejection': 'RELATIVE binding: 0x64b8f18'}, {'control': 'literal source_0x432bae', 'file_offset': '0x432bae', 'rejection': 'literal binding: source_0x432bae'}, {'control': 'literal location_0x64b8f40', 'file_offset': '0x64b6f48', 'rejection': 'literal binding: location_0x64b8f40'}, {'control': 'literal source_0x435a64', 'file_offset': '0x435a64', 'rejection': 'literal binding: source_0x435a64'}, {'control': 'literal location_0x64bb1e8', 'file_offset': '0x64b91f0', 'rejection': 'literal binding: location_0x64bb1e8'}, {'control': 'literal source_0x4356d7', 'file_offset': '0x4356d7', 'rejection': 'literal binding: source_0x4356d7'}, {'control': 'literal location_0x64b9528', 'file_offset': '0x64b7530', 'rejection': 'literal binding: location_0x64b9528'}, {'control': 'literal location_0x64b8f58', 'file_offset': '0x64b6f60', 'rejection': 'literal binding: location_0x64b8f58'}, {'control': 'literal source_0x44443f', 'file_offset': '0x44443f', 'rejection': 'literal binding: source_0x44443f'}, {'control': 'literal location_0x64c6648', 'file_offset': '0x64c4650', 'rejection': 'literal binding: location_0x64c6648'}, {'control': 'literal registration_label', 'file_offset': '0x93b741', 'rejection': 'literal binding: registration_label'}, {'control': 'literal literal_context_0x93b741', 'file_offset': '0x93b741', 'rejection': 'literal binding: registration_label'}, {'control': 'FDE range worker', 'file_offset': '0x13aa608', 'rejection': 'FDE binding: worker'}, {'control': 'import relocation kind memcpy', 'file_offset': '0x1639b8', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol index memcpy', 'file_offset': '0x1639bc', 'rejection': 'GLOB_DAT binding: memcpy'}, {'control': 'import symbol name offset memcpy', 'file_offset': '0x3e8', 'rejection': 'undefined dynamic function: memcpy'}, {'control': 'import symbol text memcpy', 'file_offset': '0x3b66', 'rejection': 'undefined dynamic function: memcpy'}], 'survived': [], 'whole_image_body_and_export_guards_bypassed': True}

def controls_exact_mismatch(value):
    return None if value == EXPECTED_CONTROLS_EXACT else 'controls.json'

EXPECTED_RELATIONS_EXACT = {'counterfactuals': [{'mutated': {'field_offset': 200, 'next_value': 9, 'order': ['register', 'store sequence', 'first channel', 'second channel', 'rearm'], 'post_call_value': 10}, 'new_byte': 200, 'original': {'field_offset': 200, 'next_value': 11, 'order': ['register', 'store sequence', 'first channel', 'second channel', 'rearm'], 'post_call_value': 10}, 'va': '0x5a7d7c8'}, {'mutated': {'field_offset': 200, 'next_value': 18446744073709551615, 'order': ['register', 'store sequence', 'first channel', 'second channel', 'rearm'], 'post_call_value': 10}, 'new_byte': 68, 'original': {'field_offset': 200, 'next_value': 11, 'order': ['register', 'store sequence', 'first channel', 'second channel', 'rearm'], 'post_call_value': 10}, 'va': '0x5a7d7d2'}, {'mutated': {'field_offset': 192, 'next_value': 11, 'order': ['register', 'store sequence', 'first channel', 'second channel', 'rearm'], 'post_call_value': 10}, 'new_byte': 192, 'original': {'field_offset': 200, 'next_value': 11, 'order': ['register', 'store sequence', 'first channel', 'second channel', 'rearm'], 'post_call_value': 10}, 'va': '0x5a7d75c'}], 'limits': 'Accepted input and normally returning digest/registration helpers are premises. Saturation means multiple items can pass the same maximum sequence to registration; no uniqueness guarantee is inferred. Both output queues may be closed independently after the sequence store. Native call order is retained in obligations, not simulated concurrency.', 'native_operands': {'second_time_parameter': 70000000, 'selection_opcode': 69, 'sequence_offset': 200, 'step_opcode': 192}, 'projection_cases': 6}

def relations_exact_mismatch(value):
    return None if value == EXPECTED_RELATIONS_EXACT else 'relations.json'

EXPECTED_VALIDATION_EXACT = {'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'platform': 'macOS arm64; static analysis of Linux x86-64 ELF', 'tools': {'python': ['Python 3.14.7'], 'capstone': ['5.0.7'], 'gnu': ['GNU objdump (GNU Binutils) 2.47.20260726', 'Copyright (C) 2026 Free Software Foundation, Inc.'], 'llvm': ['Homebrew LLVM version 18.1.4', '  Optimized build.']}, 'baseline': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 76, 'reported_cases': 382, 'skips': 3, 'provenance': 'Reused completed full baseline from the identical unchanged main and same environment, retained in prior #2523. Fresh make doctor verify passed for this batch before edits. No new full baseline run claimed.', 'log': 'baseline.log.gz'}, 'documented_skips': ['Pinned official libcore archive not supplied (HL_RE014_LIBCORE).', 'Nonce-ring test requires explicit Rust compiler and Capstone 5.0.6; host static checker uses Capstone 5.0.7.', 'Native JDK does not have a separate nested JRE.'], 'agent_metadata': {'provider': 'OpenAI', 'model': 'gpt-6-astra', 'client': 'codex-desktop', 'client_version': '26.1027.61615', 'client_version_source': 'CFBundleShortVersionString of the current desktop host application'}, 'contribution_checks': {'command': 'make doctor verify test catalogue-check reproduce', 'result': 'PASS', 'test_modules': 77, 'reported_cases': 386, 'skips': 3, 'log': 'validation.log.gz', 'log_redactions': 'Local home and analysis-venv paths only.'}, 'packet_checks': {'bodies': 1, 'bytes': 2395, 'instructions': 483, 'deep_corruption_rejections': 49}, 'captured_code_executed_or_emulated': False, 'hosted_ci': 'not observed', 'container_validation': 'not performed', 'progress_gates': 'unchanged', 'final_metadata_check': {'command': 'make doctor verify catalogue-check reproduce', 'recording': 'Run again after recording the suite result and audit; output is retained outside the self-hashed packet and reported in the PR.'}}

def validation_exact_mismatch(value):
    return None if value == EXPECTED_VALIDATION_EXACT else 'validation.json'

EXPECTED_SCOPE_CHECK_EXACT = {'checked_at': '2026-11-04T00:32:02.182576+00:00', 'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'pull_requests': 2615, 'highest_number': 2618, 'open': 593, 'merged': 1775, 'changed_file_records': 44273, 'without_patch': 5768, 'method': 'All-state paginated pulls plus title/body/changed-path/patch search. Cache reused only with unchanged head AND base. Semantic near-matches read and distinguished; final live recheck recorded before submission.', 'prior_work': [970, 2580], 'conclusion': 'No overlapping semantic claim found within stated audit limits.', 'limits': ['Unpublished or undeclared work cannot be ruled out.', 'Some file records omit patches; #1151 hits GitHub 3000-file limit.', 'Address/text matching is not an exhaustive semantic-equivalence proof.'], 'closed_unmerged': 247, 'search_pattern': '0x5a7d380|tx_hash_to_seq_num|sequence.{0,35}(saturat|registration)', 'matching_pull_requests': [{'number': 2566, 'title': 'RE-001: recover node115 consensus local versus remote message delivery', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 2565, 'title': 'RE-001: recover node115 consensus override descent and closed-channel cache commit', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 2040, 'title': 'RE-002: reconstruct node115 CPU quota and logical-count cache', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 1885, 'title': 'RE-006: map post-only admission and status on the node 94 modify path', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 1427, 'title': 'RE-007: bind node94 reserve adjustment and signed saturation', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 1140, 'title': 'Integrate 265 validated static research and tooling PR heads', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 970, 'title': 'node94: bounded consensus/server.rs static inventory', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}, {'number': 584, 'title': 'RE-009: pin node #94 RocksDB open options: block size 16/32 KiB, 128 MiB write buffer, 2/16 GiB cache, no max_open_files call', 'matches': ['Pattern matches available title/body/path/patch text; interpreted against README prior-work boundaries.']}], 'main_address_literal_matches': [], 'historical_evidence_blob_audit': 'history-audit.json', 'closest_semantic_boundary': 'See the explicit prior-work distinctions in README.md. Address-only novelty was insufficient: candidate EMA, singleton, daily-rotation, registry and firewall-cycle questions were discarded because earlier PRs covered their semantics.'}

def scope_check_exact_mismatch(value):
    return None if value == EXPECTED_SCOPE_CHECK_EXACT else 'scope-check.json'

EXPECTED_HISTORY_AUDIT_EXACT = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86', 'paths': ['research', 'tools', 'tests', 'docs', 'src'], 'method': 'All unique reachable Git blob versions under selected contribution/evidence paths, via rev-list --objects and cat-file; lowercase exact address/literal substring search. Imported artifacts and reference trees excluded. Complements all-state PR patch audit.', 'blob_count': 27456, 'bytes': 648843620, 'hits': [{'blob': '5309c6c72371fdd9b35798b35bf9e01c64fe70ef', 'path': 'research/work-items/RE-015-role-cache-94/README.md', 'matches': ['user_role_cache']}, {'blob': '3cba68cf884df93253292fb9fd641c24b28ac23a', 'path': 'research/work-items/RE-015-role-cache-94/pools.tsv', 'matches': ['user_role_cache']}, {'blob': '00fed421761aff87fbcca0020321be31cd1a792d', 'path': 'research/work-items/consensus-server-inventory-94/RESULT.md', 'matches': ['tx_hash_to_seq_num']}, {'blob': 'bb2744d4fa51278763119b0c76b4091a4dbe724c', 'path': 'research/work-items/consensus-server-inventory-94/inventory.json', 'matches': ['tx_hash_to_seq_num']}, {'blob': '8537b101c36d30d463bf5d2a32969b44afa88d04', 'path': 'research/work-items/consensus-server-inventory-94/inventory.original.json', 'matches': ['tx_hash_to_seq_num']}, {'blob': 'ba4662f22de7e2ea390295b1af6fffd3141f368a', 'path': 'tools/config_role_cache94.py', 'matches': ['user_role_cache']}, {'blob': '570c81bceeaefb3e1ebd57a64a497164fb24c561', 'path': 'tools/consensus_server_inventory.py', 'matches': ['tx_hash_to_seq_num']}, {'blob': '3422586aa9898249a919ccdca41ff2d4a0afdd7b', 'path': 'research/work-items/consensus-server-inventory-94/inventory.json', 'matches': ['tx_hash_to_seq_num']}]}

def history_audit_exact_mismatch(value):
    return None if value == EXPECTED_HISTORY_AUDIT_EXACT else 'history-audit.json'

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
    require(not scope_check_exact_mismatch(json.loads((PACKET / 'scope-check.json').read_text())), 'scope-check.json exact mismatch')
    require(not history_audit_exact_mismatch(json.loads((PACKET / 'history-audit.json').read_text())), 'history-audit.json exact mismatch')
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
