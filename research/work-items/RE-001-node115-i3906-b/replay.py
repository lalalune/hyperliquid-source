"""Static cross-check of the updater's collection ABI. Never load the target as code."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from, iter_unpack
import json
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
target = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(condition, message):
    if not condition:
        raise ValueError(message)


def decode(code, base):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    instructions = {i.address: i for i in decoder.disasm(code, base)}
    check(sum(i.size for i in instructions.values()) == len(code), hex(base))
    return instructions


def asm(i):
    return (i.mnemonic + ' ' + i.op_str).strip()


def rip(i):
    return i.address + i.size + i.disp


def expect(code, addr, value):
    check(asm(code[addr]) == value, f'{addr:x} expected {value}')


def edges(code, reloc):
    for pc in (0x2af26f0, 0x2cbdd80):
        expect(code, pc-10, 'lea r14, [rbx + 0xe70]')
        expect(code, pc-3, 'mov rdi, r14')
        check(code[pc].mnemonic == 'call' and rip(code[pc]) == 0x64e74a0, 'caller slot')
    for slot, addr in [(0x64e74a0, 0x5a7e360), (0x64b8fa0, 0x5a3be70),
                       (0x64b8fb8, 0x5a7e540)]:
        check(reloc[slot] == (8, addr), f'bad binding {slot:x}')
    for pc, addr in [(0x5a7e3b8, 0x521b4d0), (0x521b507, 0x521b4d0),
                     (0x521b5d7, 0x521b4d0), (0x5a7e471, 0x15d6730),
                     (0x5a7e5e5, 0x5242510), (0x5a3c1ed, 0x5242510),
                     (0x5a7eb84, 0x4f1c5a0), (0x5a7ee20, 0x5a8fd20)]:
        expect(code, pc, f'call {addr:#x}')
    check(rip(code[0x5a7e45d]) == 0x64b8fa0, 'vtable')
    for pc, slot in [(0x5a7e446, 0x64df508), (0x5a8fda5, 0x64df508),
                     (0x5a7ebf6, 0x64dfb50)]:
        check(code[pc].mnemonic == 'call' and rip(code[pc]) == slot, 'libc slot')
    for pc, op in [
        (0x5a7e39b, 'cmp qword ptr [rbx + 0x20], 0'), (0x5a7e3a0, 'je 0x5a7e3bf'),
        (0x5a7e3a2, 'mov rsi, qword ptr [rbx + 0x10]'), (0x5a7e3a9, 'je 0x5a7e4c8'),
        (0x5a7e3af, 'mov rdx, qword ptr [rbx + 0x18]'), (0x5a7e3b3, 'lea rdi, [rsp + 8]'),
        (0x5a7e3bf, 'mov qword ptr [rsp + 8], 0'), (0x5a7e3c8, 'mov qword ptr [rsp + 0x18], 0'),
        (0x5a7e439, 'lea rsi, [rsp + 0x30]'), (0x5a7e43e, 'mov edx, 0x140'),
        (0x5a7e5e1, 'lea rdi, [rbx + 0x40]'), (0x5a3c1e6, 'add rbx, 0x40'),
        (0x521b4f5, 'mov rsi, qword ptr [rsi + 0xe8]'),
        (0x521b5c2, 'mov rsi, qword ptr [r8 + r15*8 + 0xf0]'),
        (0x521b69d, 'add r13, 0x14'), (0x521b77a, 'add rcx, 0x14'),
        (0x5a7eb01, 'mov rbx, qword ptr [rsp + 0x10]'),
        (0x5a7ecdd, 'lea r13, [rsp + 0x180]'),
        (0x5a7ee01, 'mov eax, dword ptr [rsp + 0x28]'),
        (0x5a7ee05, 'mov byte ptr [rsp + 0x368], al'),
        (0x5a7ee16, 'mov rdi, r13'), (0x5a8fd5e, 'mov rsi, rdi'),
        (0x5a8fd9d, 'mov edx, 0xd00')]:
        expect(code, pc, op)
    for load, store, off in [(0x5a7e3e5, 0x5a7e3ea, 0), (0x5a7e3ef, 0x5a7e3f4, 8),
                              (0x5a7e3d8, 0x5a7e3dd, 16)]:
        check(code[load].disp == 8 + off and code[store].disp == 0x70 + off, 'capture')


binary = target.read_bytes()
check(sha256(binary).hexdigest() == digest, 'target digest')
print('node115', digest, flush=True)
with target.open('rb') as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    bias = text['sh_addr'] - text['sh_offset']
    reloc = {a: (info, val) for a, info, val in
             iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())}
    for slot, name in [(0x64df508, 'memcpy'), (0x64dfb50, 'memcmp')]:
        info, val = reloc[slot]
        check(info & 0xffffffff == 6 and val == 0 and
              elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name == name, name)
    data = elf.get_section_by_name('.data.rel.ro')
    check(unpack_from('<QQ', data.data(), 0x64b8fa8-data['sh_addr']) == (320, 8), 'layout')

starts = {0x2af0660, 0x2cbbbe0, 0x5a7e360, 0x521b4d0, 0x5a3be70, 0x5a7e540,
          0x5242510, 0x4f1c5a0, 0x15d6730, 0x5a8fd20}
code, bodies = {}, {}
with open('work/index/node-115-fde.tsv') as rows:
    next(rows)
    for row in rows:
        start, end, size, section, frame, *_ = row.split()
        a = int(start, 16)
        if a not in starts:
            continue
        p = int(frame, 16)
        delta, length = unpack_from('<iI', binary, p + 8)
        check((p+8+delta, length, a+length, section) ==
              (a, int(size), int(end, 16), '.text'), 'FDE')
        body = binary[a-bias:a-bias+length]
        bodies[a] = sha256(body).hexdigest()
        code.update(decode(body, a))
        print(f'FDE {a:x}..{a+length:x} {p:x}', bodies[a], flush=True)
check(set(bodies) == starts, 'missing FDE')
registered = set()
for path in ['dep-rust-alloc-01.json', 'fp-foundation.json', '../byte-windows.json']:
    for w in json.loads((Path('research/byte-windows') / path).read_text())['windows']:
        if w['start'] in bodies:
            check(w['target_body_sha256'] == bodies[w['start']], w['id'])
            registered.add(w['start'])
            print('registered', w['id'], flush=True)
            if w['start'] == 0x521b4d0:
                src = w['source']
                off = src['offset']
                witness = Path(src['path']).read_bytes()[off:off+968]
                check(sha256(witness).hexdigest() == bodies[w['start']], 'linked helper')
                print('prior linked clone_subtree raw 968/968', flush=True)

edges(code, reloc)
check({0x521b4d0, 0x5242510, 0x4f1c5a0, 0x5a3be70, 0x15d6730} <= registered, 'prior rows')
for lo, hi in [(0x5a7e39b, 0x5a7e3f9), (0x5a7eba2, 0x5a7ec68), (0x5a7ee01, 0x5a7ee25)]:
    for pc, i in code.items():
        if lo <= pc < hi:
            print(f'{pc:x}', i.bytes.hex(), asm(i), flush=True)


def search(ins, n, query):
    """Reduce the poll's branches on synthetic sorted nodes. No target execution."""
    # Keys are consecutive even integers encoded as big-endian 20-byte strings.
    # A full six-way tree of height two has 215 entries.
    height = 2 if n == 215 else int(n > 11)
    pc = 0x5a7eba2
    lower = 0
    chosen = []
    for _ in range(512):
        if pc == 0x5a7ec68:
            return result, tuple(chosen)
        i = ins[pc]
        if pc == 0x5a7eba6:
            zero = n == 0
        elif pc == 0x5a7ebb7:
            if height == 2:
                positions = list(range(36, 216, 36))
            elif height == 1:
                positions = ([7] if n == 12 else [12]) if n < 215 else list(range(6, 36, 6))
            else:
                length = {12: (5 if lower else 6), 23: 11, 215: 5}.get(n, n)
                positions = list(range(1, length+1))
            index = 0
        elif pc == 0x5a7ebe0:
            zero = index == len(positions)
        elif pc == 0x5a7ebf6:
            key = (2*(lower+positions[index])).to_bytes(20, 'big')
            width = ins[0x5a7ebe9].operands[1].imm
            sign = (query[:width] > key[:width]) - (query[:width] < key[:width])
        elif pc == 0x5a7ec13:
            zero = sign == 1
            index += int(zero)
        elif pc == 0x5a7ec1a:
            zero = sign == 0
        elif pc in (0x5a7ec23, 0x5a7ec3a):
            borrow = height == 0
            height -= 1
        elif pc == 0x5a7ec40:
            chosen.append(index)
            if index:
                lower += positions[index-1]
        elif pc in (0x5a7ec50, 0x5a7ec60):
            result = i.operands[1].imm
        take = (i.mnemonic == 'jmp' or (i.mnemonic == 'je' and zero)
                or (i.mnemonic == 'jb' and borrow) or (i.mnemonic == 'jae' and not borrow))
        pc = i.operands[0].imm if take else pc+i.size
    raise ValueError('loop bound')


def mutate(pc, pos, mask):
    raw = bytearray(code[pc].bytes)
    raw[pos] ^= mask
    return {**code, **decode(bytes(raw), pc)}


for pc in (0x2af26f0, 0x5a7e3b8, 0x5a7e3f4, 0x5a7ee05):
    try:
        edges(mutate(pc, -1 if pc != 0x5a7ee05 else -4, 1), reloc)
    except ValueError as error:
        print(f'rejected {pc:x}', error, flush=True)
    else:
        raise ValueError('control escaped')

with tempfile.TemporaryDirectory(dir='work') as tmp:
    cmd = ['rustc', '+1.95.0', '-O', str(here/'probe.rs')]
    obj = tmp+'/probe.o'
    subprocess.run(cmd + ['--crate-type=lib', '--emit=obj', '-Adead_code', '-o', obj], check=True)
    with open(obj, 'rb') as f:
        elf = ELFFile(f)
        clone, = [s for s in elf.iter_sections() if s.name.startswith('.text.') and
                  'clone_subtree' in s.name]
        print('standalone clone_subtree', clone.data_size, 'target 968', flush=True)
        for name in ['capture', 'member']:
            data = elf.get_section_by_name('.text.'+name).data()
            ops = decode(data, 0)
            for pc, i in ops.items():
                if i.mnemonic == 'call' or '0xe6' in i.op_str or '0xe8' in i.op_str or (
                        name == 'capture' and pc <= 0x23) or '0x14' in i.op_str:
                    print(name, hex(pc), asm(i), flush=True)
            if name == 'member':
                check(any(i.disp == 0xe6 for i in ops.values()) and
                      any(i.disp == 0xe8 for i in ops.values()), 'member layout')
    exe = tmp+'/probe'
    subprocess.run(cmd + ['-o', exe], check=True)
    rows = subprocess.check_output([exe], text=True).splitlines()

for label, ins in [('poll', code), ('memcmp19', mutate(0x5a7ebe9, 1, 7)),
                   ('equal inverted', mutate(0x5a7ec50, 1, 1))]:
    failures, paths = [], set()
    for line in rows:
        n, q, answer = map(int, line.split())
        got, path = search(ins, n, q.to_bytes(20, 'big'))
        paths.add(path)
        if got != answer:
            failures.append((n, q, answer, got))
    print(label, len(rows), 'paths', len(paths), 'mismatches', len(failures), failures[:2], flush=True)
    check(bool(failures) == (label != 'poll') and len(rows) == 542, label)
