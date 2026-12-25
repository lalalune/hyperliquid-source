"""Static byte provenance for two #115 fixarray paths. No target execution."""
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PAIRS = [(0x1b27f60, 0x2923c30, 0x1a03ff0), (0x4bbfaa0, 0x5b07c50, 0x4981a70)]
BASE = PAIRS[0][0]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def body(elf, row, size):
    start, end, count, section, fde, cie = row[:6]
    start, fde, cie = (int(v, 16) for v in (start, fde, cie))
    check(section == '.text' and int(end, 16) == start + size and int(count) == size, 'index')
    eh = elf.get_section_by_name('.eh_frame')
    def read(va, n):
        off = va - eh['sh_addr']
        check(0 <= off <= eh['sh_size'] - n, 'frame range')
        elf.stream.seek(eh['sh_offset'] + off)
        return elf.stream.read(n)
    # Shared zPLR CIE, R = DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    check(read(cie, 25).hex() == '1c00000000000000017a504c5200017810079b11244b051b1b', 'CIE')
    length, back, delta, span = struct.unpack('<IIiI', read(fde, 16))
    check(length >= 12 and fde + 4 - back == cie and
          fde + 8 + delta == start and span == size, 'FDE')
    read(fde, length + 4)
    text = elf.get_section_by_name(section)
    off = start - text['sh_addr']
    check(0 <= off <= text['sh_size'] - size, 'text range')
    elf.stream.seek(text['sh_offset'] + off)
    return elf.stream.read(size)


def path(code, start, decoder, first, error):
    # Relative coordinates displayed as VAs of the first copy for readability.
    offset = start - BASE
    ins = {i.address - offset: i for i in md.disasm(code, start)}
    check(sum(i.size for i in ins.values()) == len(code), 'decode')
    taken = {0x1b27fa3, 0x1b27fbc}
    if not error:
        taken.update([0x1b2849a, 0x1b28993])
    guards = {
        0x1b27f7e: 'cmp al, 1', 0x1b27fa1: 'test al, al',
        0x1b27fba: 'cmp al, 0x90', 0x1b27fc8: 'cmp al, 0xa0',
        0x1b27fcc: 'and al, 0xf', 0x1b27fce: 'mov r8d, eax',
        0x1b280ee: 'movzx ebp, r8b', 0x1b28111: 'test ebp, ebp',
        0x1b28181: 'cmp al, 9', 0x1b28420: 'cmp al, 9',
        0x1b2843f: 'cmp ebp, 1', 0x1b28492: 'cmp byte ptr [rsp + 0xa0], 0',
        0x1b2849a: f'je {0x1b286e8 + offset:#x}',
    }
    branches = {
        0x1b27fa3: ('js', 0x1b27fb3), 0x1b27fbc: ('jae', 0x1b27fc8),
        0x1b27fca: ('jae', 0x1b27fd6), 0x1b28183: ('jne', 0x1b28365),
        0x1b2842a: ('jne', 0x1b284c1), 0x1b28442: ('je', 0x1b28afc),
    }
    if not error:
        branches[0x1b28708] = ('jo', 0x1b28afc)
        guards.update({0x1b286eb: 'neg rax', 0x1b28839: 'cmp ebp, 2',
                       0x1b2883c: f'jne {0x1b28946 + offset:#x}'})
    for va, (mnemonic, dest) in branches.items():
        guards[va] = f'{mnemonic} {dest + offset:#x}'
    pc, seen = BASE, {}
    while pc not in seen:
        i = ins[pc]
        seen[pc] = i
        if i.mnemonic == 'ret':
            break
        if i.mnemonic == 'jmp' or pc in taken:
            check(i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM, 'edge')
            pc = i.operands[0].imm - offset
        else:
            pc += i.size
    check(pc == 0x1b286e7 and i.mnemonic == 'ret', 'return')
    for va, expected in guards.items():
        check(va in seen and seen[va].mnemonic + ' ' + seen[va].op_str == expected, hex(va))
    calls = [(k, i.operands[0].imm) for k, i in seen.items() if i.mnemonic == 'call']
    check(calls == [(0x1b28174, first), (0x1b28465, decoder)], 'call targets')
    return seen


def provenance(trace, error):
    # Label individual bytes. Pointers are (region, displacement) tokens.
    mem, regs = {}, {}
    aliases = {}
    for group in ('rax eax ax al', 'rbx ebx bx bl', 'rcx ecx cx cl',
                  'rdx edx dx dl', 'rsi esi si sil', 'rdi edi di dil'):
        for name in group.split():
            aliases[name] = group.split()[0]
    for n in range(8, 16):
        for suffix in ('d', 'b', 'w'):
            aliases[f'r{n}{suffix}'] = f'r{n}'

    def address(op):
        check(not op.mem.index, 'indexed')
        base = regs[i.reg_name(op.mem.base)][:8]
        check(len(set(base)) == 1, 'pointer')
        region, disp = base[0]
        return region, disp + op.mem.disp

    def cells(ptr, n):
        return [(ptr[0], ptr[1] + j) for j in range(n)]

    def read(op):
        if op.type == cs.CS_OP_IMM:
            return list(op.imm.to_bytes(op.size, 'little'))
        if op.type == cs.CS_OP_MEM:
            return [mem.get(k) for k in cells(address(op), op.size)]
        name = i.reg_name(op.reg)
        return regs.get(aliases.get(name, name), [None]*16)[:op.size]

    def write(op, data):
        if op.type == cs.CS_OP_MEM:
            mem.update(zip(cells(address(op), op.size), data))
        else:
            name = i.reg_name(op.reg)
            regs[aliases.get(name, name)] = data + [None]*(16-len(data))

    def ptr(name, region, disp=0):
        check(regs[name][:8] == [(region, disp)]*8, name + ' pointer')

    regs.update(rsp=[('stack', 0)]*8, rdi=[('out', 0)]*8, rsi=[('state', 0)]*8)
    key = [f'K{j}' for j in range(20)]
    payload = [f'N{j}' for j in range(32)]
    for pc, i in trace.items():
        if pc < 0x1b2810c:
            continue
        if pc == 0x1b286d6:
            break
        m, ops = i.mnemonic, i.operands
        if m.startswith('j') or m in ('test', 'cmp'):
            continue
        if m == 'call':
            ptr('rdi', 'stack', 0xa0)
            ptr('rsi', 'state')
            if pc == 0x1b28174:
                ptr('rdx', 'stack', 0xd0)
                check([mem[k] for k in cells(('stack', 0xd8), 16)] ==
                      [('stack', 0x130)]*8 + [20] + [0]*7, 'first buffer')
                mem.update(zip(cells(('stack', 0x130), 20), key))
                mem['stack', 0xa0] = 9
            else:
                mem.update(zip(cells(('stack', 0xa0), 40), [int(error)] + [0]*7 + payload))
            for reg in list(regs):
                if reg not in ('rsp','rbp','rbx','r12','r13','r14','r15'):
                    del regs[reg]
        elif m in ('mov', 'movzx', 'movups', 'movaps', 'movss'):
            write(ops[0], read(ops[1]))
        elif m == 'lea':
            write(ops[0], [address(ops[1])]*8)
        elif m == 'shr':
            write(ops[0], read(ops[0])[ops[1].imm//8:])
        elif m in ('xorps', 'inc', 'neg'):
            write(ops[0], [None]*ops[0].size)
        else:
            raise ValueError(m)
    expected = [int(error)] + [0]*7 + ([] if error else key + [None]*4) + payload
    actual = [mem.get(k) for k in cells(('out', 0), len(expected))]
    check(actual == expected, 'payload routing')
    ptr('rax', 'out')


def main():
    target = ROOT / 'artifacts/node/115/hl-node'
    check(hashlib.sha256(target.read_bytes()).hexdigest() == SHA, 'digest')
    print('RE-010 #3914 node #115', SHA, 'capstone', cs.__version__)
    records = json.loads((ROOT / 'research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/records.json').read_text())
    check(records['target_sha256'] == SHA, 'packet')
    wanted = {hex(x) for pair in PAIRS for x in pair[:2]}
    with (ROOT / 'work/index/node-115-fde.tsv').open() as stream:
        rows = {line.split()[0]: line.split() for line in stream if line.split()[0] in wanted}
    with target.open('rb') as stream:
        elf = ELFFile(stream)
        for start, decoder, first in PAIRS:
            code = body(elf, rows[hex(start)], 3355)
            child = body(elf, rows[hex(decoder)], 353)
            rec = next(r for r in records['records'] if r['start'] == decoder)
            check(hashlib.sha256(child).hexdigest() == rec['target_body_sha256'], 'child')
            print(f'FDE {start:#x}+3355 sha256={hashlib.sha256(code).hexdigest()}')
            for error in (False, True):
                trace = path(code, start, decoder, first, error)
                provenance(trace, error)
                print(f"  {first:#x} then {trace[0x1b28465].address:#x}->{decoder:#x}+353"
                      f" tag={int(error)} insns={len(trace)} payload32->out+{8 if error else 32:#x}")
            for va, reason in [(0x1b28465, 'call targets'), (0x1b28be3, 'payload routing')]:
                bad = bytearray(code)
                field = 1 if reason == 'call targets' else 3
                bad[va - BASE + field] ^= 8
                try:
                    provenance(path(bad, start, decoder, first, False), False)
                except ValueError as exc:
                    check(str(exc) == reason, str(exc))
                    print(f'  rejected mutation at {va-BASE+start:#x} ({reason})')
                else:
                    raise ValueError('accepted corruption')


if __name__ == '__main__':
    main()
