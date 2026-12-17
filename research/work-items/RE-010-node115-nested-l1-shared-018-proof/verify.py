"""Static def-use check for the fixarray pair path. No target execution."""
import csv
import hashlib
import io
import platform
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROWS = [
    (0x1b27f60, 0x1a03ff0, 0x2923c30, 0x17ca720),
    (0x3369840, 0x32e36c0, 0x4227d30, 0x2f44ba0),
    (0x4bbfaa0, 0x4981a70, 0x5b07c50, 0x47c1ba0),
]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def path(body, base):
    # A fresh 0x92 marker, sufficient remaining input and depth, first
    # helper tag 9, decoder tag 0, non-sentinel capacity, depth restored.
    # Each edge lists the producer of flags and selected successor (or fallthrough).
    edges = [
        ('cmp al, 1', 'jne', None), ('test rcx, rcx', 'je', None),
        ('test al, al', 'js', 0x53), ('cmp al, 0xdf', 'ja', None),
        ('cmp al, 0x90', 'jae', 0x68), ('cmp al, 0xa0', 'jae', None),
        ('test ax, ax', 'je', None), ('dec ax', 'je', None),
        ('test ebp, ebp', 'je', None), ('cmp al, 9', 'jne', None),
        ('cmp al, 9', 'jne', None), ('cmp ebp, 1', 'je', None),
        ('cmp byte ptr [rsp + 0xa0], 0', 'je', 0x788),
        ('neg rax', 'jo', None), ('cmp ebp, 2', 'jne', None),
        ('cmp ax, -1', 'jne', 0xc5d),
    ]
    code = {i.address: i for i in md.disasm(body, base)}
    pc, flags, seen = base, None, set()
    while pc in code and pc not in seen:
        seen.add(pc)
        ins = code[pc]
        yield ins
        pc += ins.size
        if ins.mnemonic == 'ret':
            require(not edges and ins.address == base + 0x787, 'return')
            return
        if ins.group(cs.CS_GRP_JUMP):
            target = ins.operands[0].imm
            if ins.mnemonic == 'jmp':
                pc = target
            else:
                source, op, taken = edges.pop(0)
                require(flags == source and ins.mnemonic == op, (hex(ins.address), flags, source))
                if taken is not None:
                    require(target == base + taken, 'branch destination')
                    pc = target
        elif ins.eflags:
            flags = ins.mnemonic + ' ' + ins.op_str
    raise ValueError('incomplete path')


# Byte provenance for moves along the selected path. Independent opaque
# labels >255 keep helper payloads distinct from constants and padding.
def provenance(trace, base, first, nonce):
    selected = {i.address-base: i.mnemonic + ' ' + i.op_str for i in trace}
    for offset, expected in {
        0x32: 'movzx eax, byte ptr [r8]',
        0x6c: 'and al, 0xf',
        0x6e: 'mov r8d, eax',
        0x18e: 'movzx ebp, r8b',
        0x219: 'movzx eax, byte ptr [rsp + 0xa0]',
        0x502: 'mov rsi, r8',
        0x50a: 'mov rsi, qword ptr [rsp + 0xa8]',
        0x788: 'mov rax, rsi',
        0x773: 'mov rax, rdi',
    }.items():
        require(selected.get(offset) == expected, expected)
    regs, mem = {}, {}
    stack, reader, out = 0x10000, 0x20000, 0x30000
    aliases = {}
    for names in ('rax eax ax al', 'rbx ebx bx bl', 'rcx ecx cx cl',
                  'rdx edx dx dl', 'rsi esi si sil', 'rdi edi di dil',
                  'rbp ebp bp bpl', *(f'r{i} r{i}d r{i}w r{i}b' for i in range(8, 16))):
        for name in names.split():
            aliases[name] = names.split()[0]

    def number(v, size=8):
        return list(v.to_bytes(size, 'little'))

    def addr(m):
        require(not m.index, 'unexpected index')
        return int.from_bytes(regs[ins.reg_name(m.base)], 'little') + m.disp

    def read(o):
        if o.type == cs.CS_OP_IMM:
            return number(o.imm, o.size)
        if o.type == cs.CS_OP_MEM:
            a = addr(o.mem)
            return [mem.get(a + k) for k in range(o.size)]
        name = ins.reg_name(o.reg)
        return regs[aliases.get(name, name)][:o.size]

    def store(a, data):
        mem.update(enumerate(data, a))

    def write(o, data):
        if o.type == cs.CS_OP_MEM:
            store(addr(o.mem), data)
        else:
            name = ins.reg_name(o.reg)
            key = aliases.get(name, name)
            tail = regs.get(key, [None]*8)[o.size:] if o.size < 4 else []
            regs[key] = (data + [0]*(o.size-len(data)) + tail)
            if o.size == 4:
                regs[key] += [0]*4

    regs.update(rsp=number(stack), rsi=number(reader), rdi=number(out), rbp=number(2))
    key, ring = list(range(256, 276)), list(range(512, 544))
    calls = []
    for ins in trace:
        off = ins.address - base
        if off < 0x1ac or 0x776 <= off < 0x788:
            continue  # post-prologue state at saved output pointer, omit epilogue
        op, args = ins.mnemonic, ins.operands
        if op == 'call':
            calls.append((off, args[0].imm))
            require(regs['rdi'] == number(stack+0xa0) and regs['rsi'] == number(reader),
                    'decoder arguments')
            if off == 0x214:
                require(regs['rdx'] == number(stack+0xd0) and regs['rcx'] == number(1)
                        and [mem[stack+i] for i in range(0xd0, 0xe8)] ==
                        number(0)+number(stack+0x130)+number(20), 'first descriptor')
                store(stack+0x130, key)
                store(stack+0xa0, [9])
            else:
                store(stack+0xa0, number(0)+ring)
            for r in ('rax rdi rsi rcx rdx r8 r9 r10 r11 xmm0 xmm1').split():
                regs.pop(r, None)
        elif op == 'lea':
            write(args[0], number(addr(args[1].mem)))
        elif op in ('mov', 'movzx', 'movss', 'movaps', 'movups'):
            write(args[0], read(args[1]))
        elif op == 'xorps' and args[0].reg == args[1].reg:
            write(args[0], [0]*16)
        elif op == 'shr':
            write(args[0], read(args[0])[args[1].imm//8:])
        elif op == 'neg':
            write(args[0], [None]*8)
        elif op == 'inc' and ins.op_str == 'eax':
            write(args[0], [None]*4)
        elif op not in ('cmp', 'test', 'jmp', 'je', 'jne', 'jo'):
            raise ValueError(ins.mnemonic + ' ' + ins.op_str)
    require(calls == [(0x214, first), (0x505, nonce)], 'callee binding')
    result = [mem[out+i] for i in range(64)]
    require(regs['rax'] == number(out), 'return pointer')
    require(result[:28] == number(0)+key, 'first field provenance')
    require(result[32:] == ring, 'nonce field provenance')


def main():
    print('RE-010 #3914 node #115', platform.python_version(), cs.__version__, elftools.__version__)
    target = Path('artifacts/node/115/hl-node')
    with target.open('rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
        print(target, SHA)
        f.seek(0)
        elf = ELFFile(f)
        frame = elf.get_section_by_name('.eh_frame')
        cfi = CallFrameInfo(io.BytesIO(frame.data()), frame.data_size, frame['sh_addr'],
                            elf.get_dwarf_info().structs, for_eh_frame=True)
        text = elf.get_section_by_name('.text')
        ro = elf.get_section_by_name('.rodata')
        with open('work/index/node-115-fde.tsv') as table:
            wanted = {va for row in ROWS for va in row}
            index = {int(r['start_va'], 16): int(r['fde_va'], 16)
                     for r in csv.DictReader(table, delimiter='\t')
                     if int(r['start_va'], 16) in wanted}

        def body(va, size):
            entry = cfi._parse_entry_at(index[va]-frame['sh_addr'])
            require((entry['initial_location'], entry['address_range']) == (va, size), 'FDE')
            f.seek(text['sh_offset'] + va - text['sh_addr'])
            return f.read(size)

        for base, first, nonce, provider in ROWS:
            raw = body(base, 3355)
            body(first, 2078)
            body(provider, 3627)
            decoder = body(nonce, 337 if nonce == 0x4227d30 else 353)
            code = list(md.disasm(decoder, nonce))
            lea = next(i for i in code if i.address == nonce+12)
            name = lea.address + lea.size + lea.operands[1].mem.disp
            f.seek(ro['sh_offset'] + name - ro['sh_addr'])
            require(lea.mnemonic == 'lea' and lea.op_str.startswith('rdx, [rip')
                    and f.read(10) == b'NonceSetDe' and code[7].op_str == 'ecx, 0xa'
                    and code[8].mnemonic == 'call' and code[8].operands[0].imm == provider,
                    'decoder identity')
            stores = [i.op_str for i in code if i.mnemonic == 'mov' and i.op_str.startswith('qword ptr [rbx')]
            require(stores == ['qword ptr [rbx + 8], r14', 'qword ptr [rbx + 0x10], r15',
                               'qword ptr [rbx + 0x18], rax', 'qword ptr [rbx + 0x20], rcx',
                               'qword ptr [rbx], rax'], str(stores))
            trace = list(path(raw, base))
            provenance(trace, base, first, nonce)
            print(f'FDE {base:#x}..{base+len(raw):#x} path={len(trace)} name={name:#x} provider={provider:#x}')
            for i in trace:
                if i.mnemonic == 'call' or i.address-base in (
                        0x6c, 0x18e, 0x1eb, 0x221, 0x4df, 0x532, 0x53a, 0x8d9,
                        0x942, 0x94a, 0x95a, 0xc83, 0xc87):
                    print(f'  {i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
            print('out[8:28]=first[0:20] out[32:64]=nonce[8:40]')
            for pos, reason in [(0x506, 'callee binding'), (0x94e, 'nonce field provenance')]:
                changed = bytearray(raw)
                changed[pos] ^= 8
                try:
                    provenance(list(path(changed, base)), base, first, nonce)
                except ValueError as error:
                    require(str(error) == reason, str(error))
                    print(f'  rejected {base+pos:#x} {raw[pos]:02x}->{changed[pos]:02x} {reason}')
                else:
                    raise ValueError('accepted corrupted caller')


if __name__ == '__main__':
    main()
