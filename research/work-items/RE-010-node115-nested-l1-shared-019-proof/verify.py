"""Offline RE-010 #3914. Run from repository root."""
import hashlib
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# pair, key reader, nonce decoder, provider, loop, loop setup, insert
CHAINS = [
    (0x1b27f60, 0x1a03ff0, 0x2923c30, 0x17ca720, 0x2b5e780, 0x2b5e86e, 0x2b6c660),
    (0x4bbfaa0, 0x4981a70, 0x5b07c50, 0x47c1ba0, 0x4ed74f0, 0x4ed761a, 0x4ef04f0),
]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, what):
    if not ok:
        raise ValueError(what)


def bodies(elf):
    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
    text = elf.get_section_by_name('.text')
    data = text.data()
    need = {v for chain in CHAINS for i, v in enumerate(chain) if i != 5}
    result = {}
    with open('work/index/node-115-fde.tsv') as index:
        next(index)
        for line in index:
            start, end, _, _, fde, *_ = line.split('\t')
            a = int(start, 16)
            if a in need:
                h = frames._parse_entry_at(int(fde, 16) - s.address).header
                n = h.initial_location + h.address_range
                require((h.initial_location, n) == (a, int(end, 16)), 'FDE range')
                result[a] = data[a-text['sh_addr']:n-text['sh_addr']]
                print(f'FDE {a:#x}..{n:#x} record={fde}')
    require(result.keys() == need, 'missing FDE')
    return result


def decode(data, base):
    ins = {i.address: i for i in md.disasm(data[base], base)}
    require(sum(i.size for i in ins.values()) == len(data[base]), 'decode gap')
    return ins


def check_edge(i, target, kind='call'):
    require(i.mnemonic == kind and i.operands[0].type == cs.CS_OP_IMM
            and i.operands[0].imm == target, f'{kind} at {i.address:#x}')


def loop_path(ins, setup, pair, sink):
    pc = min(ins)
    # Allocation path, all prefix conditionals fall through.
    while pc < setup:
        i = ins[pc]
        if i.mnemonic == 'jmp':
            require(pc < i.operands[0].imm <= setup, 'setup jump')
            pc = i.operands[0].imm
        else:
            require(i.mnemonic != 'ret', 'setup unreachable')
            pc += i.size
    require(pc == setup, 'setup boundary')
    branches = iter(['je', 'jne', 'je'])
    calls = iter([pair, sink])
    path = []
    while len(path) < 80:
        i = ins[pc]
        path.append(i)
        if i.mnemonic.startswith('j'):
            require(i.mnemonic == next(branches) and i.operands[0].imm in ins, 'loop guard')
        if i.mnemonic == 'call':
            check_edge(i, next(calls))
            if i.operands[0].imm == sink:
                require(next(branches, None) is None, 'missing guard')
                return path
        pc += i.size
    raise ValueError('missing sink')


def pair_path(ins, a):
    # New marker 0x92, available input, sufficient depth, both readers succeed.
    edges = iter([
        (0x20,'jne',0x85,0), (0x29,'je',0x4a,0), (0x43,'js',0x53,1),
        (0x58,'ja',0xa0,0), (0x5c,'jae',0x68,1), (0x6a,'jae',0x76,0),
        (0x71,'jmp',0x18e,1), (0x199,'je',0xcb1,0), (0x1a6,'je',0x768,0),
        (0x1b3,'je',0xb67,0), (0x223,'jne',0x405,0), (0x271,'jmp',0x476,1),
        (0x4ca,'jne',0x561,0), (0x4e2,'je',0xb9c,0), (0x53a,'je',0x788,1),
        (0x7a8,'jo',0xb9c,0), (0x8dc,'jne',0x9e6,0), (0x96e,'jmp',0xa26,1),
        (0xa33,'jne',0xc5d,1), (0xc92,'jmp',0x773,1)])
    pc = a
    path = []
    while len(path) < 300:
        i = ins[pc]
        path.append(i)
        pc += i.size
        if i.mnemonic.startswith('j'):
            off, kind, dest, taken = next(edges)
            require(i.address == a+off and a+dest in ins, 'branch boundary')
            check_edge(i, a+dest, kind)
            if taken:
                pc = a+dest
        if i.mnemonic == 'ret':
            require(next(edges, None) is None, 'early return')
            return path
    raise ValueError('no pair return')


# Static byte labels for two successful call results. Only model transfers in
# the selected slices. The conditional edges above are assumptions, not a VM.
KEY = bytes(range(0x41, 0x55))
NONCE = bytes(range(0x81, 0xa1))
STACK, OUT, READER = 0x10000, 0x20000, 0x30000


class Flow:
    def __init__(self):
        self.mem = {}
        self.reg = dict(rsp=STACK, rdi=OUT, rsi=READER, r15=READER, r14=0x40000)

    def put(self, addr, data):
        self.mem.update(enumerate(data, addr))

    def get(self, addr, n):
        return bytes(self.mem.get(addr+j, 0) for j in range(n))

    def clobber(self):
        for r in list(self.reg):
            if r not in ('rsp', 'rbp', 'rbx', 'r12', 'r13', 'r14', 'r15'):
                del self.reg[r]

    def transfer(self, i):
        def reg(op):
            r = i.reg_name(op.reg)
            for name in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp'):
                if r in (name, 'e'+name, name[0]+'l' if name.endswith('x') else name+'l'):
                    return 'r'+name
            return r.rstrip('bdw') if r.startswith('r') and r[1].isdigit() else r

        def addr(op):
            require(not op.mem.index, 'indexed address')
            return self.reg[i.reg_name(op.mem.base)] + op.mem.disp

        def read(op):
            if op.type == cs.CS_OP_MEM:
                return int.from_bytes(self.get(addr(op), op.size), 'little')
            if op.type == cs.CS_OP_IMM:
                return op.imm
            return self.reg.get(reg(op), 0) % (1 << (8*op.size))

        op = i.mnemonic
        if op.startswith('j') or op in ('cmp', 'test', 'nop'):
            return
        dst = i.operands[0]
        if op.startswith('mov'):
            val = read(i.operands[1])
        elif op == 'lea':
            val = addr(i.operands[1])
        elif op == 'shr':
            val = read(dst) >> read(i.operands[1])
        elif op in ('xorps', 'xor'):
            require(dst.reg == i.operands[1].reg, 'nonzero xor')
            val = 0
        elif op in ('neg', 'dec', 'inc'):
            val = -read(dst) if op == 'neg' else read(dst) + (1 if op == 'inc' else -1)
        else:
            raise ValueError(i.mnemonic)
        val %= 1 << (8*dst.size)
        if dst.type == cs.CS_OP_MEM:
            self.put(addr(dst), val.to_bytes(dst.size, 'little'))
        else:
            self.reg[reg(dst)] = val


def prove(data, ro, chain):
    a, key, nonce, provider, loop, setup, sink = chain
    decoder = decode(data, nonce)
    name = decoder[nonce+12]
    va = name.address + name.size + name.operands[1].mem.disp
    require(name.op_str.startswith('rdx, [rip') and ro(va, 10) == b'NonceSetDe', 'name')
    check_edge(decoder[nonce+0x1d], provider)
    pair = decode(data, a)
    path = pair_path(pair, a)
    for off, expected in [(0x5a,'cmp al, 0x90'), (0x68,'cmp al, 0xa0'),
                          (0x6c,'and al, 0xf'), (0x18e,'movzx ebp, r8b'),
                          (0x4df,'cmp ebp, 1'), (0x532,'cmp byte ptr [rsp + 0xa0], 0'),
                          (0x78b,'neg rax'), (0x8d9,'cmp ebp, 2')]:
        i = pair[a+off]
        require(i in path and i.mnemonic+' '+i.op_str == expected, f'guard {i.address:#x}')
    flow = Flow()
    flow.put(OUT, bytes([255])*64)
    flow.put(STACK+0xf0, bytes([255])*64)
    for i in path:
        if i.address-a < 0x1ac or 0x773 <= i.address-a < 0x788:
            continue
        if i.mnemonic != 'call':
            flow.transfer(i)
            continue
        r = flow.reg
        require(r['rsi'] == READER and r['rdi'] == STACK+0xa0, 'reader/sret')
        if i.address == a+0x214:
            check_edge(i, key)
            desc = r['rdx']
            require(flow.get(desc+8, 16) == (STACK+0x130).to_bytes(8,'little')
                    + (20).to_bytes(8,'little'), '20-byte destination')
            flow.put(STACK+0x130, KEY)
            flow.put(STACK+0xa0, b'\x09')
        else:
            check_edge(i, nonce)
            flow.put(STACK+0xa0, bytes(8)+NONCE)
        flow.clobber()
    result = flow.get(OUT, 64)
    require(result[:8] == bytes(8) and result[8:28] == KEY and result[32:] == NONCE,
            'pair layout')
    outer = decode(data, loop)
    steps = loop_path(outer, setup, a, sink)
    flow = Flow()
    for i in steps[:-1]:
        if i.mnemonic == 'call':
            caller = i
            flow.put(flow.reg['rdi'], result)
            flow.clobber()
        else:
            flow.transfer(i)
    r = flow.reg
    require(flow.get(r['rdx'], 20) == KEY and flow.get(r['rcx'], 32) == NONCE, 'sink layout')
    for i in (caller, pair[a+0x214], pair[a+0x505], pair[a+0x53a],
              pair[a+0x8d9], pair[a+0x8dc], pair[a+0x942], steps[-1]):
        print(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    print(f'NonceSetDe@{va:#x} pair+8..28 -> rdx={r["rdx"]-STACK:#x}+rsp '
          f'pair+32..64 -> rcx={r["rcx"]-STACK:#x}+rsp')


def main():
    print('RE-010 #3914 node #115', sys.version.split()[0], cs.__version__, elftools.__version__)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'target')
        print(SHA)
        f.seek(0)
        elf = ELFFile(f)
        data = bodies(elf)
        section = elf.get_section_by_name('.rodata')
        raw = section.data()

    def ro(addr, n):
        start = addr-section['sh_addr']
        return raw[start:start+n]

    for chain in CHAINS:
        prove(data, ro, chain)
        a = chain[0]
        # Change rel32 by one bit, invert JE, or shift the first nonce
        # store from +0x110 to +0x118 without changing instruction length.
        for offset, mask, reason in [
            (0x506, 1, f'call at {a+0x505:#x}'),
            (0x53b, 1, f'je at {a+0x53a:#x}'),
            (0x946, 8, 'pair layout'),
        ]:
            corrupt = bytearray(data[a])
            before = corrupt[offset]
            corrupt[offset] ^= mask
            try:
                prove({**data, a: bytes(corrupt)}, ro, chain)
            except ValueError as error:
                require(str(error) == reason, f'unexpected failure: {error}')
                print(f'rejected {a+offset:#x} {before:02x}->{corrupt[offset]:02x} ({error})')
            else:
                raise ValueError('corruption accepted')


if __name__ == '__main__':
    main()
