"""Offline RE-002 #3929. Run from repository root with Python 3.11+."""
import json
import struct
import tomllib
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base = Path('research/work-items')
vendor = Path('src/node115-db/vendor/strsim-0.11.1')
pkg = tomllib.loads((vendor / 'Cargo.toml').read_text())['package']
lib = (vendor / 'src/lib.rs').read_bytes()
check((pkg['name'], pkg['version'], pkg['license']) == ('strsim', '0.11.1', 'MIT')
      and digest(lib) == '6f0b31f95526ccc0a88ed788b6be9b929bd8ee32fd0c3f38b0399cb7e63954e3',
      'local source')
default = base / 'RE-002-node115-clap-default-errors-link'
lock = tomllib.loads((default / 'default.lock').read_text())['package']
check(any(p['name'] == 'clap' and p['version'] == '2.34.0' and
          'strsim' in p['dependencies'] for p in lock) and
      [p['version'] for p in lock if p['name'] == 'strsim'] == ['0.8.0'], 'default lock')

with open('artifacts/node/115/hl-node', 'rb') as file:
    blob = file.read()
    check(digest(blob) == target, 'node digest')
    elf = ELFFile(file)
    sections = {n: elf.get_section_by_name(n) for n in
                ('.text', '.rodata', '.eh_frame', '.rela.dyn')}

print('node115', target)
print('build inputs only: vendor strsim 0.11.1 lib.rs', digest(lib),
      'default.lock clap 2.34.0 -> strsim 0.8.0')


def read(name, va, size):
    sec = sections[name]
    delta = va - sec['sh_addr']
    check(0 <= delta <= sec['sh_size'] - size, name)
    pos = sec['sh_offset'] + delta
    return blob[pos:pos + size]


parser, collect, suggest, error = 0x1630c90, 0x165b410, 0x1635940, 0x1673b90
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
ins = {}
for start, fde, name, packet in [
    (parser, 0x1065694, 'get_matches_with', 'RE-002-i3929-p01-clap-parser-help'),
    (collect, 0x1067830, 'from_iter', default.name),
    (suggest, 0x106573c, 'did_you_mean_error', 'RE-002-node115-clap-parser-data-link'),
    (error, 0x1069118, 'unknown_argument', 'RE-002-node115-clap-error-methods-link'),
]:
    # These four FDEs share the same zPLR CIE, R = pcrel | sdata4.
    _, back, rel, size = struct.unpack('<IIiI', read('.eh_frame', fde, 16))
    cie = fde + 4 - back
    check(cie == 0x103d604 and read('.eh_frame', cie + 8, 16) ==
          bytes.fromhex('017a504c5200017810079b11244b051b'), 'CIE')
    check(fde + 8 + rel == start, 'FDE location')
    body = read('.text', start, size)
    folder = base / packet
    census = start == parser
    meta = json.loads((folder / ('census.json' if census else 'linked-comparison.json')).read_text())
    row, = [r for r in meta['records'] if r['start'] == start]
    check(meta['target_sha256'] == target and name in row['source_symbol']
          and row['end'] == start + size, 'reference extent')
    pos = row['source_offset']
    source = (folder / ('bodies.bin' if census else 'source-code.bin')).read_bytes()[pos:pos+size]
    check(len(source) == size and digest(source) == row['source_body_sha256' if census else 'source_sha256']
          and digest(body) == row['target_body_sha256' if census else 'sha256'], 'body hashes')
    diff = {i for i in range(size) if body[i] != source[i]}
    if census:
        fields = [(r['offset'], r['width']) for r in row['relocations']]
    else:
        fields = [(o, 4) for o, kind, _, _ in row['fields'] if kind in (2, 4, 9)]
    mask = {i for off, width in fields for i in range(off, off + width)}
    if census:
        tls = [r['offset'] for r in row['relocations'] if r['kind'] == 22]
        check(tls == [8208, 8928, 11981, 16693], 'TLS sites')
        for off in tls:
            check(source[off-2:off+4].hex() == '8b3500000000' and
                  body[off-2:off+4].hex() == 'c7c6b0fbffff', 'TLS relaxation')
            mask.update((off-2, off-1))
        print('TLS GOTTPOFF offsets', tls, '8b3500000000 -> c7c6b0fbffff')
    check(diff <= mask and max(mask) < size, 'non-relocation difference')
    decoded = list(decoder.disasm(body, start))
    check(sum(i.size for i in decoded) == size, 'decode')
    ins.update((i.address, i) for i in decoded)
    print(f'{name} FDE={fde:#x} [{start:#x},{start+size:#x}) raw={size-len(diff)}/{size}'
          f' outside_mask={size-len(mask)}/{size-len(mask)}')
    print(' source', digest(source), 'target', digest(body))

rela = sections['.rela.dyn']
slots = {}
for addr, info, addend in struct.iter_unpack('<QQq', read('.rela.dyn', rela['sh_addr'], rela['sh_size'])):
    if addr in (0x64dfca8, 0x64e1c80):
        check(info == 8 and addr not in slots, 'relative relocation')
        slots[addr] = addend


def rip(pc):
    i = ins[pc]
    check(i.reg_name(i.operands[-1].mem.base) == 'rip', 'RIP operand')
    return pc + i.size + i.disp


def sequence(pc, expected):
    for op in expected.split('|'):
        i = ins[pc]
        check(i.mnemonic + ' ' + i.op_str == op, hex(pc))
        pc += i.size
    return pc


check(ins[0x1631f3f].mnemonic == 'call' and ins[0x1631f3f].operands[0].imm == collect, 'collect')
check(rip(0x165b492) == rip(0x1631f52) == 0x64dfca8 and slots[0x64dfca8] == 0x16815e0,
      'shared UTF-8 slot')
sequence(0x165b4aa, 'call r13|cmp dword ptr [rsp + 0x10], 1|je 0x165b4fa')
pc = sequence(0x1631f58, 'cmp dword ptr [rsp + 0x130], 1|je 0x1634ce3|'
              'mov rdx, qword ptr [rsp + 0x138]|mov rcx, qword ptr [rsp + 0x140]|'
              'mov r14, qword ptr [rsp + 0x188]|lea rdi, [rsp + 0x70]|'
              'mov rsi, qword ptr [rsp + 0x28]|mov r8, qword ptr [rsp + 0x30]')
check(pc == 0x1631f8d and ins[pc].mnemonic == 'call' and rip(pc) == 0x64e1c80
      and slots[rip(pc)] == suggest, 'suggestion edge')
check(read('.rodata', rip(0x1635977), 5) == b'\x02--\xc0\0', 'long flag')
sequence(0x16359f1, 'mov ecx, 1|mov rsi, r12|mov rdx, r13')
sequence(0x16359ff, 'mov r9, r15|push rax|push r14|call 0x1673b90')
sequence(0x1673bac, 'mov qword ptr [rsp + 0x30], rcx|mov qword ptr [rsp + 0x38], r8')
sequence(0x1673bd0, 'mov r12, r8')
# R12 is callee-saved in this ABI. Check for local overwrites before the test.
for addr, i in ins.items():
    if 0x1673bd3 <= addr < 0x1673c6c:
        check(all(not i.reg_name(reg).startswith('r12') for reg in i.regs_access()[1]),
              'suffix length clobbered')
sequence(0x1673c6c, 'test r12, r12|je 0x1673cb3')
sequence(0x1673c71, 'lea rax, [rsp + 0x30]')
check(read('.rodata', rip(0x1673c87), 4) == b'\xc0\x01\n\0', 'suffix format')
sequence(0x1673cb3, 'mov edi, 1')
sequence(0x1673cc7, 'mov byte ptr [rax], 0xa|mov qword ptr [rsp], 1|'
         'mov qword ptr [rsp + 8], rax|mov qword ptr [rsp + 0x10], 1')
check(read('.rodata', rip(0x1673d77), 19) == b"\xc0\x11 Found argument '", 'error format')
for pc in (0x1631f3f, 0x165b492, 0x165b4aa, 0x1631f52, 0x1631f8d, 0x1635977,
           0x16359f1, 0x16359fc, 0x1635a05, 0x1673bd0, 0x1673c6c, 0x1673c6f,
           0x1673c87, 0x1673cc7, 0x1673d77):
    i = ins[pc]
    print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
for slot in sorted(slots):
    print(f'RELATIVE {slot:#x} -> {slots[slot]:#x}')


def destination(code):
    op, = decoder.disasm(code, 0x16359fc)
    check(op.size == 3 and op.op_str == 'r8d, r8d', 'length operands')
    # XOR self clears the register. OR self preserves the unknown incoming value.
    return {'xor': 'newline-only', 'or': 'unknown'}[op.mnemonic]


real = ins[0x16359fc].bytes
bad = bytes([real[0], 0x09, real[2]])
check(destination(real) == 'newline-only' and destination(bad) == 'unknown', 'length control')
print('success path: suffix=(1,0) -> newline-only; control', bad.hex(),
      'or r8d, r8d -> unknown, rejected')
