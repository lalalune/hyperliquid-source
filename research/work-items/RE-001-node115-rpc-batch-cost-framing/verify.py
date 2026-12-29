#!/usr/bin/env python3
"""Authenticate node115 rpc-batch-cost-framing; static reads only, no capture execution."""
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
BODIES = {'counter_wrapper': (92675632, 92675781, 16375944, '679ca150c5fef7fc1956c6e07113d8a1bdc71563e3c3dcb1c9bcecb33ed740b2'), 'batch_cost': (95775152, 95775418, 16594116, 'd6d11a4d343473b01b85eaa97170230993e2329704cf3c25caaed16de56e7148'), 'header_context': (92442688, 92442855, 16371248, 'c0c201674f4284f0f419a1616bc7f69b0ec4755fbe423830b30f0d05dde6ccf0'), 'fixed_prefix_context': (93749408, 93749707, 16497192, '004854a492518ab48e6f2e5ad94addef11ff2b195992aeb592e0325aa2962ecf'), 'varint_context': (92416080, 92416260, 16369528, 'f6322b8b42e8ec64d7cceb9eb1178a845594992d4a14e69d64c1a836eeb11d56')}
SLOTS = {105772192: 104193584, 105630584: 4430897, 105772320: 23600544, 105582320: 4430897}
SUPPORT = {}
LITERALS = {'source_0x439c31': (4430897, b'z_forks/bincode-fork/src/enc/write.rs'), 'location_0x64bcb78': (105630592, b'%\x00\x00\x00\x00\x00\x00\x00N\x00\x00\x00\t\x00\x00\x00'), 'location_0x64b0ef0': (105582328, b'%\x00\x00\x00\x00\x00\x00\x00N\x00\x00\x00\t\x00\x00\x00'), 'result_cleanup_dispatch': (9657888, b'k\xc0\xf2\x04k\xc0\xf2\x04k\xc0\xf2\x04~\xc0\xf2\x04k\xc0\xf2\x04\x97\xc0\xf2\x04k\xc0\xf2\x04t\xc0\xf2\x04')}
IMPORTS = {}
INCOMING = {'counter_wrapper': [], 'batch_cost': [], 'header_context': [], 'fixed_prefix_context': [], 'varint_context': []}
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
            row['scope'] = 'RPC batch cost composes header contribution H with V(payload count) and the sum of V(payload length)+payload length. The counted loop reads pointer-array entries and length metadata without payload content. The fixed header prefix is eight u64 varint costs plus one byte; the remaining header routine is opaque. Checked counter overflow and ordinary result propagation are retained. Varint primitive is credited prior work, not a new codec or full serialized-size claim.'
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


EXPECTED_BATCH_COST_GNU_TXT_EXACT = ['# gnu: full owning FDE 0x5b569b0..0x5b56aba decoded; retained 0x5b569b0..0x5b56aba', ' 5b569b0:\t55                                           \tpush   rbp', ' 5b569b1:\t41 57                                        \tpush   r15', ' 5b569b3:\t41 56                                        \tpush   r14', ' 5b569b5:\t41 55                                        \tpush   r13', ' 5b569b7:\t41 54                                        \tpush   r12', ' 5b569b9:\t53                                           \tpush   rbx', ' 5b569ba:\t48 83 ec 38                                  \tsub    rsp,0x38', ' 5b569be:\t49 89 d7                                     \tmov    r15,rdx', ' 5b569c1:\t48 89 fb                                     \tmov    rbx,rdi', ' 5b569c4:\t4c 8b 36                                     \tmov    r14,QWORD PTR [rsi]', ' 5b569c7:\t48 89 e7                                     \tmov    rdi,rsp', ' 5b569ca:\t4c 89 f6                                     \tmov    rsi,r14', ' 5b569cd:\te8 6e 26 cd ff                               \tcall   5829040 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51f3f0>', ' 5b569d2:\t48 8b 04 24                                  \tmov    rax,QWORD PTR [rsp]', ' 5b569d6:\t48 83 f8 08                                  \tcmp    rax,0x8', ' 5b569da:\t75 7f                                        \tjne    5b56a5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f19d5>', ' 5b569dc:\t49 8b ae 80 01 00 00                         \tmov    rbp,QWORD PTR [r14+0x180]', ' 5b569e3:\t4d 8b b6 88 01 00 00                         \tmov    r14,QWORD PTR [r14+0x188]', ' 5b569ea:\t49 8b 77 10                                  \tmov    rsi,QWORD PTR [r15+0x10]', ' 5b569ee:\t48 89 e7                                     \tmov    rdi,rsp', ' 5b569f1:\t4c 89 f2                                     \tmov    rdx,r14', ' 5b569f4:\te8 57 be cc ff                               \tcall   5822850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x525be0>', ' 5b569f9:\t48 8b 04 24                                  \tmov    rax,QWORD PTR [rsp]', ' 5b569fd:\t48 83 f8 08                                  \tcmp    rax,0x8', ' 5b56a01:\t75 6f                                        \tjne    5b56a72 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f19be>', ' 5b56a03:\t4d 85 f6                                     \ttest   r14,r14', ' 5b56a06:\t74 4a                                        \tje     5b56a52 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f19de>', ' 5b56a08:\t49 c1 e6 03                                  \tshl    r14,0x3', ' 5b56a0c:\t4d 8b 7f 10                                  \tmov    r15,QWORD PTR [r15+0x10]', ' 5b56a10:\t45 31 e4                                     \txor    r12d,r12d', ' 5b56a13:\t66 66 66 66 2e 0f 1f 84 00 00 00 00 00       \tdata16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]', ' 5b56a20:\t4a 8b 44 25 00                               \tmov    rax,QWORD PTR [rbp+r12*1+0x0]', ' 5b56a25:\t4c 8b 68 20                                  \tmov    r13,QWORD PTR [rax+0x20]', ' 5b56a29:\t48 89 e7                                     \tmov    rdi,rsp', ' 5b56a2c:\t4c 89 fe                                     \tmov    rsi,r15', ' 5b56a2f:\t4c 89 ea                                     \tmov    rdx,r13', ' 5b56a32:\te8 19 be cc ff                               \tcall   5822850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x525be0>', ' 5b56a37:\t48 8b 04 24                                  \tmov    rax,QWORD PTR [rsp]', ' 5b56a3b:\t48 83 f8 08                                  \tcmp    rax,0x8', ' 5b56a3f:\t75 31                                        \tjne    5b56a72 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f19be>', ' 5b56a41:\t4d 03 2f                                     \tadd    r13,QWORD PTR [r15]', ' 5b56a44:\t72 67                                        \tjb     5b56aad <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f1983>', ' 5b56a46:\t4d 89 2f                                     \tmov    QWORD PTR [r15],r13', ' 5b56a49:\t49 83 c4 08                                  \tadd    r12,0x8', ' 5b56a4d:\t4d 39 e6                                     \tcmp    r14,r12', ' 5b56a50:\t75 ce                                        \tjne    5b56a20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f1a10>', ' 5b56a52:\t48 c7 03 08 00 00 00                         \tmov    QWORD PTR [rbx],0x8', ' 5b56a59:\teb 40                                        \tjmp    5b56a9b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f1995>', ' 5b56a5b:\t48 8b 4c 24 18                               \tmov    rcx,QWORD PTR [rsp+0x18]', ' 5b56a60:\t48 89 4b 18                                  \tmov    QWORD PTR [rbx+0x18],rcx', ' 5b56a64:\t0f 10 44 24 08                               \tmovups xmm0,XMMWORD PTR [rsp+0x8]', ' 5b56a69:\t0f 11 43 08                                  \tmovups XMMWORD PTR [rbx+0x8],xmm0', ' 5b56a6d:\t48 89 03                                     \tmov    QWORD PTR [rbx],rax', ' 5b56a70:\teb 29                                        \tjmp    5b56a9b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f1995>', ' 5b56a72:\t48 8b 4c 24 18                               \tmov    rcx,QWORD PTR [rsp+0x18]', ' 5b56a77:\t48 89 4c 24 30                               \tmov    QWORD PTR [rsp+0x30],rcx', ' 5b56a7c:\t0f 10 44 24 08                               \tmovups xmm0,XMMWORD PTR [rsp+0x8]', ' 5b56a81:\t0f 29 44 24 20                               \tmovaps XMMWORD PTR [rsp+0x20],xmm0', ' 5b56a86:\t48 89 03                                     \tmov    QWORD PTR [rbx],rax', ' 5b56a89:\t0f 28 44 24 20                               \tmovaps xmm0,XMMWORD PTR [rsp+0x20]', ' 5b56a8e:\t0f 11 43 08                                  \tmovups XMMWORD PTR [rbx+0x8],xmm0', ' 5b56a92:\t48 8b 44 24 30                               \tmov    rax,QWORD PTR [rsp+0x30]', ' 5b56a97:\t48 89 43 18                                  \tmov    QWORD PTR [rbx+0x18],rax', ' 5b56a9b:\t48 89 d8                                     \tmov    rax,rbx', ' 5b56a9e:\t48 83 c4 38                                  \tadd    rsp,0x38', ' 5b56aa2:\t5b                                           \tpop    rbx', ' 5b56aa3:\t41 5c                                        \tpop    r12', ' 5b56aa5:\t41 5d                                        \tpop    r13', ' 5b56aa7:\t41 5e                                        \tpop    r14', ' 5b56aa9:\t41 5f                                        \tpop    r15', ' 5b56aab:\t5d                                           \tpop    rbp', ' 5b56aac:\tc3                                           \tret', ' 5b56aad:\t48 8d 3d c4 60 96 00                         \tlea    rdi,[rip+0x9660c4]        # 64bcb78 <__register_atfork@plt+0xcafe8>', ' 5b56ab4:\tff 15 66 8a 98 00                            \tcall   QWORD PTR [rip+0x988a66]        # 64df520 <__register_atfork@plt+0xed990>']

def batch_cost_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BATCH_COST_GNU_TXT_EXACT else 'batch_cost.gnu.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if batch_cost_gnu_txt_exact_mismatch(open(_exact_dir / 'batch_cost.gnu.txt').read().splitlines()):
        raise AssertionError('batch_cost.gnu.txt exact mismatch')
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
