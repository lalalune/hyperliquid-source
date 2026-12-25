# SPDX-License-Identifier: MIT
"""RE-007 #3920. Run from repository root. No captured code is run."""
import json
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM
from elftools.elf.elffile import ELFFile

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = Path('research/byte-windows/dex-registry-l1map-filter-keys.json')
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def check(ok):
    if not ok:
        raise ValueError('evidence mismatch')


def digest(data):
    return sha256(data).hexdigest()


def load_elf():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        check(digest(f.read()) == NODE)
        elf = ELFFile(f)
        check(elf['e_machine'] == 'EM_X86_64' and elf.little_endian)
        hdr, eh, code = [elf.get_section_by_name(s)
                         for s in ('.eh_frame_hdr', '.eh_frame', '.text')]
        h, frame, text = hdr.data(), eh.data(), code.data()
        base = hdr['sh_addr']
        check(h[:4].hex() == '011b033b')
        count, = unpack_from('<I', h, 8)
        table = {base + pc: base + loc - eh['sh_addr']
                 for pc, loc in (unpack_from('<ii', h, 12 + i*8) for i in range(count))}

    def body(va, size):
        off = table[va]
        length, back, rel, extent = unpack_from('<IIiI', frame, off)
        cie = off + 4 - back
        # zPLR augmentation, signed four-byte PC-relative FDE pointer.
        check(frame[cie+8:cie+14] == b'\x01zPLR\0' and frame[cie+24] == 0x1b)
        check(12 <= length <= len(frame)-off-4 and extent == size)
        check(eh['sh_addr'] + off + 8 + rel == va)
        start = va - code['sh_addr']
        check(0 <= start <= len(text)-size)
        return text[start:start+size]
    return body


def decode(data, base=0):
    ins = {i.address: i for i in MD.disasm(data, base)}
    check(sum(i.size for i in ins.values()) == len(data))
    return ins


def expect(ins, p, *lines):
    for line in lines:
        i = ins[p]
        check((i.mnemonic + ' ' + i.op_str).strip() == line)
        p += i.size
    return p


def caller(body, va, size, reader, out, it):
    ins = decode(body(va, size), va)
    d = 0 if va == 0x2a84e60 else 2
    p = va + d
    reg = 'rbp' if not d else 'r12'
    expect(ins, p+0x18, 'mov r13, rsi')
    expect(ins, p+0x23, f'movabs {reg}, 0x8000000000000000')
    expect(ins, p+0x32, 'cmp r8, 1', f'jne {p+0x74:#x}',
           'mov rax, qword ptr [r13 + 0x6c8]', f'cmp rax, {reg}', f'jne {p+0xb3:#x}')
    expect(ins, p+0x44, 'mov rax, qword ptr [r13 + 0x6d0]', 'xor ecx, ecx',
           'mov rsi, rax', 'test rax, rax', 'setne dil', f'je {p+0x60:#x}',
           'mov rsi, qword ptr [r13 + 0x6e0]', 'mov rdx, qword ptr [r13 + 0x6d8]',
           'mov cl, dil', 'xor edi, edi', 'mov r8, rcx', f'jmp {p+0x11b:#x}')
    expect(ins, p+0x74, 'mov rbx, r9', 'mov edi, 8')
    alloc = ins[p+0x7c]
    check(alloc.mnemonic == 'call' and alloc.address+alloc.size+alloc.disp == 0x64df480)
    expect(ins, p+0x82, 'test rax, rax')
    check(ins[p+0x85].mnemonic == 'je')
    expect(ins, p+0x8b, 'mov qword ptr [rax], rbx',
           f'mov qword ptr [rsp + {out:#x}], 1',
           f'mov qword ptr [rsp + {out+8:#x}], rax',
           f'mov qword ptr [rsp + {out+16:#x}], 1', f'jmp {p+0x17c:#x}')
    expect(ins, p+0xb3, 'mov rdx, qword ptr [r13 + 0x6e0]')
    expect(ins, p+0xf0, 'mov rdx, qword ptr [r13 + 0x6d0]',
           'imul rdi, rcx, 0xb8', 'add rdi, rdx', 'imul rax, rax, 0xb8',
           'add rax, rdx', 'imul rcx, rsi, 0xb8', 'add rcx, rdx', 'mov r8d, 2',
           *(f'mov qword ptr [rsp + {it+n*8:#x}], {r}' for n, r in
             enumerate('r8 rdi rax rdx rcx 0 rax rdx rsi'.split())),
           f'lea rdi, [rsp + {out:#x}]', f'lea rsi, [rsp + {it:#x}]', f'call {reader:#x}')
    print(f'{va:#x}+{size} cmp@{p+0x32:#x} {ins[p+0x32].bytes.hex()} '
          f'call@{p+0x177:#x} {ins[p+0x177].bytes.hex()} -> {reader:#x} '
          f'R9 singleton bypass -> {p+0x17c:#x} Vec@rsp+{out:#x} iter@rsp+{it:#x}')


def paths(data):
    """Follow only the local null checks. Stop before the predicate or result writes."""
    ins = decode(data)
    covered = set()
    traces = []
    for start, zero, goal in [(0xa9, True, None), (0x21f, True, 0x2d2),
                              (0x1ef, False, 0x211), (0x1ef, True, 0x2d2)]:
        p = start
        trace = []
        tested = False
        for _ in range(9):
            if p == goal or (goal is None and p in (0xb0, 0xb4)):
                break
            i = ins[p]
            trace.append(f'{p:x}')
            covered.update(range(p, p+i.size))
            if i.mnemonic == 'xor':
                expect(ins, p, 'xor eax, eax')
                zero = True
            elif i.mnemonic == 'lea':
                expect(ins, p, 'lea rdx, [rax + 8]')
            elif i.mnemonic == 'test':
                expect(ins, p, 'test rax, rax')
                tested = True
            elif i.mnemonic in ('jne', 'je', 'jmp'):
                check(tested or i.mnemonic == 'jmp')
                if i.mnemonic == 'jmp' or (i.mnemonic == 'je') == zero:
                    p = i.operands[0].imm
                    continue
            else:
                raise ValueError('unexpected path')
            p += i.size
        else:
            raise ValueError('no join')
        if start == 0xa9:
            first_exit = p
        traces.append('>'.join(trace + [f'{p:x}']))
    empty = ins[0x81].operands[0].imm
    check(empty == first_exit)
    for pc, op in [(0x81,'jmp'), (0x9b,'je'), (0xdd,'je'), (0x10d,'je')]:
        covered.update(range(pc, expect(ins, pc, f'{op} {empty:#x}')))
    end = expect(ins, empty, 'mov qword ptr [rbx], 0', 'mov qword ptr [rbx + 8], 8',
                 'mov qword ptr [rbx + 0x10], 0', 'jmp 0x2e3')
    covered.update(range(empty, end))
    for i in ins.values():
        if i.mnemonic.endswith('nop'):
            covered.update(range(i.address, i.address+i.size))
    return covered, ' '.join(traces)


def reader(body, w, va, helper):
    src = w['source']
    check(w['start'] == va and w['end'] == va+813 and src['length'] == 813)
    target = body(va, 813)
    rust = Path(src['path']).read_bytes()[src['offset']:src['offset']+813]
    check(digest(target) == w['target_body_sha256'] and digest(rust) == src['body_sha256'])
    print(f'{va:#x}+813 target={digest(target)} rust={digest(rust)}')
    rel = w['relocations']
    fields = json.loads(Path(rel['path']).read_text())
    for key in rel['pointer']:
        fields = fields[key]
    offsets = [0x94, 0x125, 0x204, 0x2a9, 0x301, 0x321, 0x329]
    check([(r['offset'], r['width']) for r in fields] == [(o, 4) for o in offsets])
    for data in (target, rust):
        calls = [i for i in decode(data).values() if i.mnemonic == 'call']
        check([i.address+i.size-4 for i in calls] == offsets)
        check(all(i.imm_size == 4 or i.disp_size == 4 for i in calls))
    mask = {o+j for o in offsets for j in range(4)}
    raw = {j for j in range(813) if target[j] != rust[j]}
    diff = raw - mask
    check(len(diff) == 61)
    print('raw_equal', 813-len(raw), 'reloc_bytes', len(mask), 'nonrel', len(diff),
          'offsets_hex', ' '.join(f'{j:x}' for j in sorted(diff)))
    for name, data in [('node', target), ('rust', rust)]:
        covered, trace = paths(data)
        check(diff <= covered)
        print(name, trace, 'unexplained=0')
        print(name, '+a9', data[0xa9:0xd0].hex(), '+1ef', data[0x1ef:0x200].hex(),
              '+21f', data[0x21f:0x230].hex())
        ins = decode(data)
        expect(ins, 0x1c, 'mov rax, qword ptr [rsi]', 'cmp rax, 2', 'jne 0x40',
               'mov rdx, qword ptr [r15 + 8]', 'mov rcx, qword ptr [r15 + 0x10]', 'jmp 0xec')
        expect(ins, 0x40, 'cmp rax, 2', 'jne 0x90')
        expect(ins, 0xa4, 'mov rax, qword ptr [r15]', 'jmp 0x40')
        expect(ins, 0x18f, 'mov rax, qword ptr [rsp + 0x20]', 'cmp rax, 2', 'jne 0x1b0')
        expect(ins, 0x1b0, 'cmp rax, 2', 'jne 0x200')
        expect(ins, 0x218, 'mov rax, qword ptr [rsp + 0x20]', 'jmp 0x1b0')
        expect(ins, 0x2be, 'mov rax, qword ptr [rsp + 0x20]', 'cmp rax, 2',
               'jne 0x1b0', 'jmp 0x19a')
        expect(ins, 0x6c, 'je 0xa9')
        expect(ins, 0x1e1, 'je 0x21f')
        expect(ins, 0x9d, 'cmp qword ptr [rdx + 0x48], 0', 'jne 0x11b')
        expect(ins, 0x211, 'cmp qword ptr [rdx + 0x48], 0', 'jne 0x286')
        for pc in (0xe2, 0x248):
            expect(ins, pc, 'cmp qword ptr [rdx + 0x50], 0')
        for pc in (0x11b, 0x286):
            expect(ins, pc, 'mov r12, qword ptr [rax]')
    live = decode(target, va)
    for pc in (0x93, 0x203):
        expect(live, va+pc, f'call {helper:#x}')
    tree = body(helper, 551)
    ti = decode(tree)
    # Inspect destinations directly. Capstone can omit write access on MOVUPS.
    stores = [pc for pc, i in ti.items() if i.mnemonic.startswith('mov')
              and i.operands[0].type == X86_OP_MEM]
    check(stores == [0xd, 0xce, 0xd5, 0xdc, 0x1e5, 0x1e9, 0x1f1])
    expect(ti, 0x47, 'lea rcx, [rdi + 0x10]')
    expect(ti, 0xce, 'mov qword ptr [rdi], 1', 'mov qword ptr [rdi + 8], rax',
           'xorps xmm0, xmm0', 'movups xmmword ptr [rcx], xmm0')
    expect(ti, 0x1d1, 'lea rax, [rsi + rcx*8]', 'add rax, 0x798',
           'imul rdx, rcx, 0xb0', 'add rdx, rsi')
    print(f'tree {helper:#x}+551 @+1d1 {tree[0x1d1:0x1e5].hex()} '
          'key=node+0x798+8*i value=node+176*i')
    bad = bytearray(target)
    bad[0x20c] ^= 1  # JE -> JNE, retain valid branch target and length
    check(decode(bytes(bad))[0x20b].mnemonic == 'jne')
    try:
        paths(bytes(bad))
    except ValueError:
        print('control +20b reversed null branch rejected')
    else:
        raise ValueError('corruption passed')


def main():
    body = load_elf()
    print('RE-007 #3920 node115', NODE)
    caller(body, 0x2a84e60, 13374, 0x22b2120, 0x280, 0x550)
    for va in (0x5582180, 0x5585290):
        caller(body, va, 12547, 0x5aca0f0, 0x228, 0x490)
    a, b = json.loads(SHARD.read_text())['windows']
    reader(body, a, 0x22b2120, 0x238aaf0)
    reader(body, b, 0x5aca0f0, 0x51380a0)


if __name__ == '__main__':
    main()
