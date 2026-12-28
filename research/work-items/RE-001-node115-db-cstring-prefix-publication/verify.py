#!/usr/bin/env python3
"""Authenticate node115 db-cstring-prefix-publication; static reads only, no capture execution."""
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
BODIES = {'collector': (58454304, 58454577, 18953400, 'ffa9302623b958069d029008c15c52ddc85a5242548d65be78c7752d8af7739c')}
SLOTS = {105772824: 21096800, 105311000: 59737536, 105311656: 4393741, 105772704: 23596080, 105772192: 104193584}
SUPPORT = {}
LITERALS = {'source_0x430b0d': (4393741, b'/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db.rs'), 'location_0x646eda8': (105311664, b'7\x00\x00\x00\x00\x00\x00\x00u\x02\x00\x00<\x00\x00\x00'), 'literal_context_0x7a1618': (8001048, b'called `Result::unwrap()` on an `Err` value0001020304050607080910111213141516171')}
IMPORTS = {}
INCOMING = {'collector': []}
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
            row['scope'] = '64-byte DB input-row to 16-byte converted-pair collection, exact success sentinel and successful-prefix publication on normal or unwinding exit. Converter semantics are existing context; allocation validity, wider DB APIs and nonlocal exception handling remain unclosed.'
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


EXPECTED_COLLECTOR_GNU_TXT_EXACT = ['# gnu: full owning FDE 0x37bf120..0x37bf231 decoded; retained 0x37bf120..0x37bf231', ' 37bf120:\t55                                           \tpush   rbp', ' 37bf121:\t41 57                                        \tpush   r15', ' 37bf123:\t41 56                                        \tpush   r14', ' 37bf125:\t41 55                                        \tpush   r13', ' 37bf127:\t41 54                                        \tpush   r12', ' 37bf129:\t53                                           \tpush   rbx', ' 37bf12a:\t48 83 ec 58                                  \tsub    rsp,0x58', ' 37bf12e:\t48 8b 02                                     \tmov    rax,QWORD PTR [rdx]', ' 37bf131:\t48 8b 4a 08                                  \tmov    rcx,QWORD PTR [rdx+0x8]', ' 37bf135:\t48 39 f7                                     \tcmp    rdi,rsi', ' 37bf138:\t74 74                                        \tje     37bf1ae <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2589282>', ' 37bf13a:\t48 89 f3                                     \tmov    rbx,rsi', ' 37bf13d:\t49 89 fe                                     \tmov    r14,rdi', ' 37bf140:\t48 89 44 24 08                               \tmov    QWORD PTR [rsp+0x8],rax', ' 37bf145:\t48 8b 42 10                                  \tmov    rax,QWORD PTR [rdx+0x10]', ' 37bf149:\t48 29 fb                                     \tsub    rbx,rdi', ' 37bf14c:\t48 c1 eb 06                                  \tshr    rbx,0x6', ' 37bf150:\t48 89 0c 24                                  \tmov    QWORD PTR [rsp],rcx', ' 37bf154:\t48 c1 e1 04                                  \tshl    rcx,0x4', ' 37bf158:\t4c 8d 24 01                                  \tlea    r12,[rcx+rax*1]', ' 37bf15c:\t49 83 c4 08                                  \tadd    r12,0x8', ' 37bf160:\t48 f7 db                                     \tneg    rbx', ' 37bf163:\t4c 8b 2d ae 05 d2 02                         \tmov    r13,QWORD PTR [rip+0x2d205ae]        # 64df718 <__register_atfork@plt+0xedb88>', ' 37bf16a:\t45 31 ff                                     \txor    r15d,r15d', ' 37bf16d:\t31 ed                                        \txor    ebp,ebp', ' 37bf16f:\t90                                           \tnop', ' 37bf170:\t4b 8b 74 be 30                               \tmov    rsi,QWORD PTR [r14+r15*4+0x30]', ' 37bf175:\t4b 8b 54 be 38                               \tmov    rdx,QWORD PTR [r14+r15*4+0x38]', ' 37bf17a:\t48 8d 7c 24 38                               \tlea    rdi,[rsp+0x38]', ' 37bf17f:\t41 ff d5                                     \tcall   r13', ' 37bf182:\t31 c0                                        \txor    eax,eax', ' 37bf184:\t48 3b 44 24 38                               \tcmp    rax,QWORD PTR [rsp+0x38]', ' 37bf189:\t71 35                                        \tjno    37bf1c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2589270>', ' 37bf18b:\t0f 10 44 24 40                               \tmovups xmm0,XMMWORD PTR [rsp+0x40]', ' 37bf190:\t43 0f 11 44 3c f8                            \tmovups XMMWORD PTR [r12+r15*1-0x8],xmm0', ' 37bf196:\t48 ff cd                                     \tdec    rbp', ' 37bf199:\t49 83 c7 10                                  \tadd    r15,0x10', ' 37bf19d:\t48 39 eb                                     \tcmp    rbx,rbp', ' 37bf1a0:\t75 ce                                        \tjne    37bf170 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x25892c0>', ' 37bf1a2:\t48 8b 0c 24                                  \tmov    rcx,QWORD PTR [rsp]', ' 37bf1a6:\t48 29 e9                                     \tsub    rcx,rbp', ' 37bf1a9:\t48 8b 44 24 08                               \tmov    rax,QWORD PTR [rsp+0x8]', ' 37bf1ae:\t48 89 08                                     \tmov    QWORD PTR [rax],rcx', ' 37bf1b1:\t48 83 c4 58                                  \tadd    rsp,0x58', ' 37bf1b5:\t5b                                           \tpop    rbx', ' 37bf1b6:\t41 5c                                        \tpop    r12', ' 37bf1b8:\t41 5d                                        \tpop    r13', ' 37bf1ba:\t41 5e                                        \tpop    r14', ' 37bf1bc:\t41 5f                                        \tpop    r15', ' 37bf1be:\t5d                                           \tpop    rbp', ' 37bf1bf:\tc3                                           \tret', ' 37bf1c0:\t0f 10 44 24 38                               \tmovups xmm0,XMMWORD PTR [rsp+0x38]', ' 37bf1c5:\t0f 10 4c 24 48                               \tmovups xmm1,XMMWORD PTR [rsp+0x48]', ' 37bf1ca:\t0f 29 4c 24 20                               \tmovaps XMMWORD PTR [rsp+0x20],xmm1', ' 37bf1cf:\t0f 29 44 24 10                               \tmovaps XMMWORD PTR [rsp+0x10],xmm0', ' 37bf1d4:\t48 8d 3d 3d 24 fe fc                         \tlea    rdi,[rip+0xfffffffffcfe243d]        # 7a1618 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x55a6e18>', ' 37bf1db:\t48 8d 0d 36 f9 ca 02                         \tlea    rcx,[rip+0x2caf936]        # 646eb18 <__register_atfork@plt+0x7cf88>', ' 37bf1e2:\t4c 8d 05 bf fb ca 02                         \tlea    r8,[rip+0x2cafbbf]        # 646eda8 <__register_atfork@plt+0x7d218>', ' 37bf1e9:\t48 8d 54 24 10                               \tlea    rdx,[rsp+0x10]', ' 37bf1ee:\tbe 2b 00 00 00                               \tmov    esi,0x2b', ' 37bf1f3:\tff 15 a7 04 d2 02                            \tcall   QWORD PTR [rip+0x2d204a7]        # 64df6a0 <__register_atfork@plt+0xedb10>', ' 37bf1f9:\t0f 0b                                        \tud2', ' 37bf1fb:\t48 89 c3                                     \tmov    rbx,rax', ' 37bf1fe:\teb 1a                                        \tjmp    37bf21a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2589216>', ' 37bf200:\t48 89 c3                                     \tmov    rbx,rax', ' 37bf203:\t48 8b 74 24 10                               \tmov    rsi,QWORD PTR [rsp+0x10]', ' 37bf208:\t48 85 f6                                     \ttest   rsi,rsi', ' 37bf20b:\t74 0d                                        \tje     37bf21a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2589216>', ' 37bf20d:\t48 8b 7c 24 18                               \tmov    rdi,QWORD PTR [rsp+0x18]', ' 37bf212:\t31 d2                                        \txor    edx,edx', ' 37bf214:\tff 15 86 02 d2 02                            \tcall   QWORD PTR [rip+0x2d20286]        # 64df4a0 <__register_atfork@plt+0xed910>', ' 37bf21a:\t48 8b 44 24 08                               \tmov    rax,QWORD PTR [rsp+0x8]', ' 37bf21f:\t48 8b 0c 24                                  \tmov    rcx,QWORD PTR [rsp]', ' 37bf223:\t48 29 e9                                     \tsub    rcx,rbp', ' 37bf226:\t48 89 08                                     \tmov    QWORD PTR [rax],rcx', ' 37bf229:\t48 89 df                                     \tmov    rdi,rbx', ' 37bf22c:\te8 1f 18 c3 02                               \tcall   63f0a50 <_Unwind_Resume@plt>']

def collector_gnu_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_COLLECTOR_GNU_TXT_EXACT else 'collector.gnu.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if collector_gnu_txt_exact_mismatch(open(_exact_dir / 'collector.gnu.txt').read().splitlines()):
        raise AssertionError('collector.gnu.txt exact mismatch')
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
