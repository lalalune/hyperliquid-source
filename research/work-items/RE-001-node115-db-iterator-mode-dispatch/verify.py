#!/usr/bin/env python3
"""Authenticate node115 db-iterator-mode-dispatch; static reads only, no capture execution."""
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
BODIES = {'constructor': (44096080, 44096318, 18258076, '685869887c4ccca829ab14825e968e9c1b8a069aa30505079d6ecb34374b5982'), 'mode_zero': (97732640, 97732653, 16701576, 'a94581d877e6e615597d2b9329fdce60cd262b5c42bf011e6ac1a26c0ba5614c'), 'mode_one': (97732656, 97732669, 16701596, 'a452f0b30f9a1c95e1f38d10dcaccfa990eda72a5cbe0bdf1f7bfc93ed0d1d25'), 'key_forward': (97732672, 97732743, 16701616, 'e861f9e8fc66e9ac6d42fbbc2d819e72b61912cd111bc0d2ac94554eb2ef5e85'), 'key_reverse': (97732752, 97732823, 16701644, 'f15fcbec5bb5f71093ea8d00fca465075676c684934bc891ac2a3f3b89e4089d')}
SLOTS = {105800096: 97733776, 105798584: 97731872, 105798552: 97732656, 105798560: 97732640, 105798568: 97732752, 105798576: 97732672, 105054656: 4511904, 105773104: 23596048, 105772224: 23596203}
SUPPORT = {}
LITERALS = {'source_0x44d8a0': (4511904, b'/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_iterator.rs'), 'location_0x64301c0': (105054664, b'@\x00\x00\x00\x00\x00\x00\x00m\x00\x00\x003\x00\x00\x00')}
IMPORTS = {}
INCOMING = {'constructor': [], 'mode_zero': [105798560], 'mode_one': [105798552], 'key_forward': [105798576], 'key_reverse': [105798568]}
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
            row['scope'] = 'DB iterator constructor mode/direction dispatch through four native virtual slots and initialized output fields. Concrete virtual implementations, key ordering, iterator validity and source enum names remain unresolved.'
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


EXPECTED_CONSTRUCTOR_GNU_TXT_EXACT = ['# gnu: full owning FDE 0x2a0da50..0x2a0db3e decoded; retained 0x2a0da50..0x2a0db3e', ' 2a0da50:\t41 57                                        \tpush   r15', ' 2a0da52:\t41 56                                        \tpush   r14', ' 2a0da54:\t41 55                                        \tpush   r13', ' 2a0da56:\t41 54                                        \tpush   r12', ' 2a0da58:\t53                                           \tpush   rbx', ' 2a0da59:\t48 83 ec 40                                  \tsub    rsp,0x40', ' 2a0da5d:\t49 89 d4                                     \tmov    r12,rdx', ' 2a0da60:\t49 89 f7                                     \tmov    r15,rsi', ' 2a0da63:\t48 89 fb                                     \tmov    rbx,rdi', ' 2a0da66:\t49 bd 00 00 00 00 00 00 00 80                \tmovabs r13,0x8000000000000000', ' 2a0da70:\tff 15 2a 87 ad 03                            \tcall   QWORD PTR [rip+0x3ad872a]        # 64e61a0 <__register_atfork@plt+0xf4610>', ' 2a0da76:\t49 89 c6                                     \tmov    r14,rax', ' 2a0da79:\t49 8b 7f 30                                  \tmov    rdi,QWORD PTR [r15+0x30]', ' 2a0da7d:\t48 89 c6                                     \tmov    rsi,rax', ' 2a0da80:\tff 15 32 81 ad 03                            \tcall   QWORD PTR [rip+0x3ad8132]        # 64e5bb8 <__register_atfork@plt+0xf4028>', ' 2a0da86:\t4c 89 6c 24 08                               \tmov    QWORD PTR [rsp+0x8],r13', ' 2a0da8b:\t4c 89 6c 24 20                               \tmov    QWORD PTR [rsp+0x20],r13', ' 2a0da90:\t4c 89 74 24 38                               \tmov    QWORD PTR [rsp+0x38],r14', ' 2a0da95:\t48 85 c0                                     \ttest   rax,rax', ' 2a0da98:\t74 7a                                        \tje     2a0db14 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a91c>', ' 2a0da9a:\t49 89 c7                                     \tmov    r15,rax', ' 2a0da9d:\t41 0f b6 04 24                               \tmovzx  eax,BYTE PTR [r12]', ' 2a0daa2:\t85 c0                                        \ttest   eax,eax', ' 2a0daa4:\t74 12                                        \tje     2a0dab8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a978>', ' 2a0daa6:\t83 f8 01                                     \tcmp    eax,0x1', ' 2a0daa9:\t75 18                                        \tjne    2a0dac3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a96d>', ' 2a0daab:\t4c 89 ff                                     \tmov    rdi,r15', ' 2a0daae:\tff 15 e4 80 ad 03                            \tcall   QWORD PTR [rip+0x3ad80e4]        # 64e5b98 <__register_atfork@plt+0xf4008>', ' 2a0dab4:\tb0 01                                        \tmov    al,0x1', ' 2a0dab6:\teb 35                                        \tjmp    2a0daed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a943>', ' 2a0dab8:\t4c 89 ff                                     \tmov    rdi,r15', ' 2a0dabb:\tff 15 df 80 ad 03                            \tcall   QWORD PTR [rip+0x3ad80df]        # 64e5ba0 <__register_atfork@plt+0xf4010>', ' 2a0dac1:\teb 28                                        \tjmp    2a0daeb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a945>', ' 2a0dac3:\t49 8b 74 24 08                               \tmov    rsi,QWORD PTR [r12+0x8]', ' 2a0dac8:\t49 8b 54 24 10                               \tmov    rdx,QWORD PTR [r12+0x10]', ' 2a0dacd:\t41 80 7c 24 01 01                            \tcmp    BYTE PTR [r12+0x1],0x1', ' 2a0dad3:\t75 0d                                        \tjne    2a0dae2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a94e>', ' 2a0dad5:\t4c 89 ff                                     \tmov    rdi,r15', ' 2a0dad8:\tff 15 ca 80 ad 03                            \tcall   QWORD PTR [rip+0x3ad80ca]        # 64e5ba8 <__register_atfork@plt+0xf4018>', ' 2a0dade:\tb0 01                                        \tmov    al,0x1', ' 2a0dae0:\teb 0b                                        \tjmp    2a0daed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x333a943>', ' 2a0dae2:\t4c 89 ff                                     \tmov    rdi,r15', ' 2a0dae5:\tff 15 c5 80 ad 03                            \tcall   QWORD PTR [rip+0x3ad80c5]        # 64e5bb0 <__register_atfork@plt+0xf4020>', ' 2a0daeb:\t31 c0                                        \txor    eax,eax', ' 2a0daed:\t4c 89 2b                                     \tmov    QWORD PTR [rbx],r13', ' 2a0daf0:\t4c 89 6b 18                                  \tmov    QWORD PTR [rbx+0x18],r13', ' 2a0daf4:\t4c 89 73 30                                  \tmov    QWORD PTR [rbx+0x30],r14', ' 2a0daf8:\t4c 89 7b 38                                  \tmov    QWORD PTR [rbx+0x38],r15', ' 2a0dafc:\t88 43 40                                     \tmov    BYTE PTR [rbx+0x40],al', ' 2a0daff:\tc6 43 41 00                                  \tmov    BYTE PTR [rbx+0x41],0x0', ' 2a0db03:\t48 89 d8                                     \tmov    rax,rbx', ' 2a0db06:\t48 83 c4 40                                  \tadd    rsp,0x40', ' 2a0db0a:\t5b                                           \tpop    rbx', ' 2a0db0b:\t41 5c                                        \tpop    r12', ' 2a0db0d:\t41 5d                                        \tpop    r13', ' 2a0db0f:\t41 5e                                        \tpop    r14', ' 2a0db11:\t41 5f                                        \tpop    r15', ' 2a0db13:\tc3                                           \tret', ' 2a0db14:\t48 8d 3d a5 26 a2 03                         \tlea    rdi,[rip+0x3a226a5]        # 64301c0 <__register_atfork@plt+0x3e630>', ' 2a0db1b:\tff 15 0f 1d ad 03                            \tcall   QWORD PTR [rip+0x3ad1d0f]        # 64df830 <__register_atfork@plt+0xedca0>', ' 2a0db21:\t0f 0b                                        \tud2', ' 2a0db23:\t48 89 c3                                     \tmov    rbx,rax', ' 2a0db26:\t48 8d 7c 24 08                               \tlea    rdi,[rsp+0x8]', ' 2a0db2b:\te8 f0 a3 a2 ff                               \tcall   2437f20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3910510>', ' 2a0db30:\t48 89 df                                     \tmov    rdi,rbx', ' 2a0db33:\te8 18 2f 9e 03                               \tcall   63f0a50 <_Unwind_Resume@plt>', ' 2a0db38:\tff 15 82 19 ad 03                            \tcall   QWORD PTR [rip+0x3ad1982]        # 64df4c0 <__register_atfork@plt+0xed930>']

def constructor_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CONSTRUCTOR_GNU_TXT_EXACT else 'constructor.gnu.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if constructor_gnu_txt_exact_mismatch(open(_exact_dir / 'constructor.gnu.txt').read().splitlines()):
        raise AssertionError('constructor.gnu.txt exact mismatch')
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
