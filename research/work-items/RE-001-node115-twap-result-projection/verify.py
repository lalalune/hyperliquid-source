#!/usr/bin/env python3
"""Authenticate node115 twap-result-projection; static reads only, no capture execution."""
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
BODIES = {'create_result': (85473856, 85474334, 16094272, 'f985562e46498b3f81ae3e20ee8860e1b3a179c2156adb2381597bdf24656144'), 'cancel_result': (85475920, 85476218, 16094504, '71084faff98063a90f1d8f2a78acb7ed667f6c2824af23c99c8aeba5edb03b22')}
SLOTS = {}
SUPPORT = {}
LITERALS = {'status': (9564803, b'status'), 'running': (9564784, b'running'), 'error': (9564791, b'error'), 'success': (9564796, b'success'), 'twapId': (9561207, b'twapId'), 'literal_context_0x91f283': (9564803, b'statushyperliquidity_ensure_orderspointsspot_to_rangeensure_order_bucket_guardfi'), 'literal_context_0x91f270': (9564784, b'runningerrorsuccessstatushyperliquidity_ensure_orderspointsspot_to_rangeensure_o'), 'literal_context_0x91f277': (9564791, b'errorsuccessstatushyperliquidity_ensure_orderspointsspot_to_rangeensure_order_bu'), 'literal_context_0x91e477': (9561207, b'twapIddeployerFeepriorityGasszientryPxpositionValueunrealizedPnlreturnOnEquityli'), 'literal_context_0x91f27c': (9564796, b'successstatushyperliquidity_ensure_orderspointsspot_to_rangeensure_order_bucket_')}
IMPORTS = {}
INCOMING = {'create_result': [], 'cancel_result': []}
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
            row['scope'] = 'TWAP create and cancel results share a mode-dependent one-field status wrapper and an error map, but their successful values differ: create emits running with a mode-dependent twapId structure; cancel emits the string success. The raw niche marker, ordered calls and first-error exits are bound. Generic MessagePack encoding, TWAP lifecycle and execution remain outside the claim.'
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


EXPECTED_CANCEL_RESULT_GNU_TXT_EXACT = ['# gnu: full owning FDE 0x5184250..0x518437a decoded; retained 0x5184250..0x518437a', ' 5184250:\t41 57                                        \tpush   r15', ' 5184252:\t41 56                                        \tpush   r14', ' 5184254:\t41 54                                        \tpush   r12', ' 5184256:\t53                                           \tpush   rbx', ' 5184257:\t48 83 ec 18                                  \tsub    rsp,0x18', ' 518425b:\t49 89 d6                                     \tmov    r14,rdx', ' 518425e:\t49 89 f7                                     \tmov    r15,rsi', ' 5184261:\t48 89 fb                                     \tmov    rbx,rdi', ' 5184264:\t49 bc 00 00 00 00 00 00 00 80                \tmovabs r12,0x8000000000000000', ' 518426e:\t80 7a 0b 00                                  \tcmp    BYTE PTR [rdx+0xb],0x0', ' 5184272:\t74 32                                        \tje     51842a6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc418a>', ' 5184274:\t48 8d 7c 24 08                               \tlea    rdi,[rsp+0x8]', ' 5184279:\t4c 89 f6                                     \tmov    rsi,r14', ' 518427c:\tba 01 00 00 00                               \tmov    edx,0x1', ' 5184281:\te8 7a 9e 64 00                               \tcall   57ce100 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57a330>', ' 5184286:\t48 8b 44 24 08                               \tmov    rax,QWORD PTR [rsp+0x8]', ' 518428b:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 518428f:\t74 32                                        \tje     51842c3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc416d>', ' 5184291:\t48 8b 4c 24 10                               \tmov    rcx,QWORD PTR [rsp+0x10]', ' 5184296:\t4c 89 23                                     \tmov    QWORD PTR [rbx],r12', ' 5184299:\t48 89 43 08                                  \tmov    QWORD PTR [rbx+0x8],rax', ' 518429d:\t48 89 4b 10                                  \tmov    QWORD PTR [rbx+0x10],rcx', ' 51842a1:\te9 c5 00 00 00                               \tjmp    518436b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40c5>', ' 51842a6:\t48 8d 7c 24 08                               \tlea    rdi,[rsp+0x8]', ' 51842ab:\t4c 89 f6                                     \tmov    rsi,r14', ' 51842ae:\tba 01 00 00 00                               \tmov    edx,0x1', ' 51842b3:\te8 e8 a8 64 00                               \tcall   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>', ' 51842b8:\t48 8b 44 24 08                               \tmov    rax,QWORD PTR [rsp+0x8]', ' 51842bd:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 51842c1:\t75 ce                                        \tjne    5184291 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc419f>', ' 51842c3:\t41 80 7e 0b 00                               \tcmp    BYTE PTR [r14+0xb],0x0', ' 51842c8:\t74 1a                                        \tje     51842e4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc414c>', ' 51842ca:\t48 8d 35 b2 af 79 fb                         \tlea    rsi,[rip+0xfffffffffb79afb2]        # 91f283 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x54291ad>', ' 51842d1:\tba 06 00 00 00                               \tmov    edx,0x6', ' 51842d6:\t4c 89 f7                                     \tmov    rdi,r14', ' 51842d9:\te8 82 b5 64 00                               \tcall   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>', ' 51842de:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 51842e2:\t75 7c                                        \tjne    5184360 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40d0>', ' 51842e4:\t4d 39 27                                     \tcmp    QWORD PTR [r15],r12', ' 51842e7:\t75 23                                        \tjne    518430c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc4124>', ' 51842e9:\t48 8d 35 8c af 79 fb                         \tlea    rsi,[rip+0xfffffffffb79af8c]        # 91f27c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x54291b4>', ' 51842f0:\tba 07 00 00 00                               \tmov    edx,0x7', ' 51842f5:\t4c 89 f7                                     \tmov    rdi,r14', ' 51842f8:\te8 63 b5 64 00                               \tcall   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>', ' 51842fd:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 5184301:\t75 5d                                        \tjne    5184360 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40d0>', ' 5184303:\t49 83 c4 04                                  \tadd    r12,0x4', ' 5184307:\t4c 89 23                                     \tmov    QWORD PTR [rbx],r12', ' 518430a:\teb 5f                                        \tjmp    518436b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40c5>', ' 518430c:\t48 8d 7c 24 08                               \tlea    rdi,[rsp+0x8]', ' 5184311:\t4c 89 f6                                     \tmov    rsi,r14', ' 5184314:\tba 01 00 00 00                               \tmov    edx,0x1', ' 5184319:\te8 e2 9d 64 00                               \tcall   57ce100 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57a330>', ' 518431e:\t48 8b 44 24 08                               \tmov    rax,QWORD PTR [rsp+0x8]', ' 5184323:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 5184327:\t75 32                                        \tjne    518435b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40d5>', ' 5184329:\t48 8d 35 47 af 79 fb                         \tlea    rsi,[rip+0xfffffffffb79af47]        # 91f277 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x54291b9>', ' 5184330:\tba 05 00 00 00                               \tmov    edx,0x5', ' 5184335:\t4c 89 f7                                     \tmov    rdi,r14', ' 5184338:\te8 23 b5 64 00                               \tcall   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>', ' 518433d:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 5184341:\t75 1d                                        \tjne    5184360 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40d0>', ' 5184343:\t49 8b 77 08                                  \tmov    rsi,QWORD PTR [r15+0x8]', ' 5184347:\t49 8b 57 10                                  \tmov    rdx,QWORD PTR [r15+0x10]', ' 518434b:\t4c 89 f7                                     \tmov    rdi,r14', ' 518434e:\te8 0d b5 64 00                               \tcall   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>', ' 5184353:\t48 83 f8 02                                  \tcmp    rax,0x2', ' 5184357:\t74 aa                                        \tje     5184303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc412d>', ' 5184359:\teb 05                                        \tjmp    5184360 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc40d0>', ' 518435b:\t48 8b 54 24 10                               \tmov    rdx,QWORD PTR [rsp+0x10]', ' 5184360:\t4c 89 23                                     \tmov    QWORD PTR [rbx],r12', ' 5184363:\t48 89 43 08                                  \tmov    QWORD PTR [rbx+0x8],rax', ' 5184367:\t48 89 53 10                                  \tmov    QWORD PTR [rbx+0x10],rdx', ' 518436b:\t48 89 d8                                     \tmov    rax,rbx', ' 518436e:\t48 83 c4 18                                  \tadd    rsp,0x18', ' 5184372:\t5b                                           \tpop    rbx', ' 5184373:\t41 5c                                        \tpop    r12', ' 5184375:\t41 5e                                        \tpop    r14', ' 5184377:\t41 5f                                        \tpop    r15', ' 5184379:\tc3                                           \tret']

def cancel_result_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CANCEL_RESULT_GNU_TXT_EXACT else 'cancel_result.gnu.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if cancel_result_gnu_txt_exact_mismatch(open(_exact_dir / 'cancel_result.gnu.txt').read().splitlines()):
        raise AssertionError('cancel_result.gnu.txt exact mismatch')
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
