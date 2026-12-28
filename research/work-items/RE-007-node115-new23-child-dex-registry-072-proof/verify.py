"""Static #115 dex_registry_keys caller and live-map recheck proof. MIT."""
import hashlib
import json
import re
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = Path('artifacts/node/115/hl-node')
PRIOR = Path('research/work-items/RE-007-i3916-dex-registry-l1map-keys')
ROWS = [(0x2a88c90, 0x22b2450, 0x2a84990, 0x2a8bc40, 0x2a83ef0),
        (0x55890d0, 0x5ac9df0, 0x55817e0, 0x5609fb0, 0x5580d10),
        (0x5589510, 0x5ac9df0, 0x5581cb0, 0x5609df0, 0x55806e0)]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def load():
    with NODE.open('rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
        elf = ELFFile(f)
        require(elf['e_machine'] == 'EM_X86_64', 'architecture')
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections()
                    if s.name in ('.text', '.rodata', '.eh_frame', '.data.rel.ro')]
        rela = elf.get_section_by_name('.rela.dyn')
        slots = {a: v for a, t, v in struct.iter_unpack('<QQq', rela.data()) if t == 8}

    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(hex(a))

    frames = {}
    with open('work/index/node-115-fde.tsv') as f:
        next(f)
        for line in f:
            a, end, _, section, ptr, cie, *_ = line.split()
            if section == '.text':
                frames[int(a, 16)] = tuple(int(x, 16) for x in (end, ptr, cie))

    def body(a):
        end, ptr, cie = frames[a]
        size, back, disp, span = struct.unpack('<IIiI', read(ptr, 16))
        require(size >= 12 and ptr+4-back == cie and ptr+8+disp == a
                and a+span == end, 'FDE '+hex(a))
        return read(a, span)

    loc = 0x648b990
    length, line, col = struct.unpack('<QII', read(loc+8, 16))
    path = read(slots[loc], length)
    require(path == b'l1/src/dex_registry/clearinghouses.rs' and (line, col) == (11, 29), 'location')
    print('node115', SHA, 'capstone', cs.__version__)
    print(f'location {loc:#x} -> {slots[loc]:#x} {path.decode()}:{line}:{col}')
    return body, slots


def decode(a, data):
    code = {i.address-a: i for i in md.disasm(data, a)}
    require(sum(i.size for i in code.values()) == len(data), 'decode')
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm-a in code, 'branch boundary')
    return code


def direct(code, off):
    i = code[off]
    require(i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM, 'direct call')
    return i.operands[0].imm


def rip(i):
    require(i.reg_name(i.operands[-1].mem.base) == 'rip', 'RIP')
    return i.address+i.size+i.disp


def child(body):
    built = (PRIOR/'bodies.bin').read_bytes()
    records = json.loads((PRIOR/'records.json').read_text(encoding="utf-8"))['records']
    for r, a in zip(records, (ROWS[0][1], ROWS[1][1]), strict=True):
        data = body(a)
        off = r['source_offset']
        obj = built[off:off+757]
        require(r['start'] == a and len(data) == len(obj) == 757 and
                hashlib.sha256(obj).hexdigest() == r['source_body_sha256'], 'child object')
        code = decode(a, data)
        fields = set()
        for rel in r['relocations']:
            p = rel['offset']
            require(rel['width'] == 4 and rel['addend'] == -4, 'relocation')
            fields.update(range(p, p+4))
        diff = {j for j, pair in enumerate(zip(data, obj)) if pair[0] != pair[1]}
        require(len(fields) == 32 and diff <= fields, 'outside relocations')
        calls = [x for x in r['relocations'] if '17dex_registry_keys4keys8Value176' in x['symbol']
                 and 'Iterator4next' in x['symbol']]
        require([x['offset'] for x in calls] == [96, 468], 'child symbols')
        nxt = direct(code, 95)
        require(direct(code, 467) == nxt and len(body(nxt)) == 551, 'next FDE')
        print(f'child {a:#x} raw_diff={len(diff)}/757 outside_32=0 next={nxt:#x} x2')


def block(code, start, end, expected, label):
    # Compare contiguous decoded operands. Branch labels are FDE-relative.
    base = code[0].address
    actual = []
    p = start
    while p < end:
        i = code[p]
        args = re.sub(r'(?:xmmword|qword|dword|word|byte) ptr ', '', i.op_str).replace(' ', '')
        if i.group(cs.CS_GRP_JUMP):
            args = '@%x' % (i.operands[0].imm-base)
        if i.mnemonic != 'nop':
            actual.append(i.mnemonic+':'+args)
        p += i.size
    require(p == end and actual == expected.split(), label)


def bind(row, c, h, slots):
    a, key, helper, mode, move = row
    require(direct(c, 0x2f4) == key and direct(c, 0x35a) == helper, 'collector/consumer')
    require(direct(c, 0x16f) == direct(h, 0x43c) == move, 'move peer')
    require(direct(h, 0x39d) == mode, 'mode peer')
    require(c[0x3c7].mnemonic == 'lea' and rip(c[0x3c7]) == 0x648b990, 'owner')
    count = 0x1340 if a == ROWS[2][0] else 0x7d0
    block(c, 0x27, 0x2e, f'mov:r15,[r14+{count-8:#x}]', 'list pointer')
    block(c, 0x10f, 0x127, f"""
        mov:r15,[r12+rbp] cmp:r15,[r14+{count:#x}] jae:@3af mov:rbx,[r14+{count-8:#x}]
    """, 'live list')
    block(c, 0x20d, 0x212, 'mov:rbx,[rsp+0x30]', 'restore')
    block(c, 0x57, 0x5c, 'mov:[rsp+0x30],rbx', 'save')
    block(c, 0x11, 0x27, f"""
        mov:rbx,rsi mov:r14,rdi mov:r13,[rdi+{count:#x}] test:r13,r13 je:@212
    """, 'entry')
    block(c, 0x212, 0x2f4, """
        mov:rax,[r14+0x6c8] mov:rcx,rax neg:rcx jno:@24e
        mov:rax,[r14+0x6d0] xor:ecx,ecx mov:rsi,rax test:rax,rax setne:dil je:@23d
        mov:rsi,[r14+0x6e0] mov:rdx,[r14+0x6d8] mov:cl,dil xor:edi,edi mov:r8,rcx jmp:@2b6
        mov:rdx,[r14+0x6e0] test:rdx,rdx je:@285 mov:rcx,[r14+0x6d8]
        xor:esi,esi cmp:rcx,rax cmovae:rsi,rax sub:rcx,rsi mov:rdi,rax sub:rdi,rcx
        mov:rsi,rdx sub:rsi,rdi ja:@28b add:rdx,rcx xor:esi,esi mov:rax,rdx jmp:@28b
        xor:ecx,ecx xor:eax,eax xor:esi,esi mov:rdx,[r14+0x6d0]
        imul:rdi,rcx,0xb8 add:rdi,rdx imul:rax,rax,0xb8 add:rax,rdx
        imul:rcx,rsi,0xb8 add:rcx,rdx mov:r8d,2
        mov:[rsp+0x38],r8 mov:[rsp+0x40],rdi mov:[rsp+0x48],rax mov:[rsp+0x50],rdx
        mov:[rsp+0x58],rcx mov:[rsp+0x60],0 mov:[rsp+0x68],rax mov:[rsp+0x70],rdx
        mov:[rsp+0x78],rsi lea:rdi,[rsp+0xf0] lea:rsi,[rsp+0x38]
    """, 'map iterator')
    block(c, 0x2f9, 0x35a, """
        mov:rax,[rsp+0xf0] mov:[rsp+0x28],rax mov:r12,[rsp+0xf8] mov:rbp,[rsp+0x100]
        test:rbp,rbp je:@368 shl:rbp,3 xor:r15d,r15d lea:r13,[rsp+0x80]
        mov:rdx,[r12+r15] mov:[rsp+0x80],0 mov:[rsp+8],3 mov:[rsp],2
        mov:rdi,r14 mov:rsi,rbx xor:ecx,ecx mov:r9,r13
    """, 'key arguments')
    require([c[x].operands[0].size for x in (0x334,0x340,0x348)] == [8,4,4], 'argument widths')
    block(c, 0x35f, 0x37b, """
        add:r15,8 cmp:rbp,r15 jne:@330 mov:rsi,[rsp+0x28] test:rsi,rsi je:@381
        shl:rsi,3 mov:rdi,r12 xor:edx,edx
    """, 'loop')
    block(c, 0x381, 0x38e, 'add:r14,0x670 mov:rdi,r14 mov:rsi,rbx', 'post loop')
    block(c, 0x394, 0x397, 'mov:rdi,rax', 'forward')
    for p, dest in [(0x37b,0x635de30),(0x38e,0x369a210),(0x397,0x3693030)]:
        require(c[p].mnemonic == 'call' and slots[rip(c[p])] == dest, 'indirect')
    block(h, 0xa, 0x54, """
        sub:rsp,0x138 mov:r13,r8 mov:r12,rcx mov:rbx,rdx mov:r14,rsi mov:r15,rdi
        movabs:rbp,0x8000000000000000 mov:rax,[r9] mov:rdx,rax sub:rdx,2
        mov:ecx,1 cmovae:rcx,rdx test:rcx,rcx je:@b7 cmp:rcx,1 jne:@2f2 test:al,1 je:@2f2
    """, 'descriptor zero')
    block(h, 0x2f2, 0x324, """
        mov:[rsp+0x30],rbx cmp:[r15+0x6c8],rbp jne:@338 mov:rsi,[r15+0x6d0]
        test:rsi,rsi je:@419 mov:rdx,[r15+0x6d8] lea:rdi,[rsp+0xa0] lea:rcx,[rsp+0x30]
    """, 'live tree')
    require(direct(h, 0x324) == 0x35bf460 and direct(h, 0x344) == 0x4556410, 'search')
    block(h, 0x329, 0x344, """
        cmp:[rsp+0xa0],0 je:@352 jmp:@419 lea:rdi,[r15+0x6c8] lea:rsi,[rsp+0x30]
    """, 'live ring')
    block(h, 0x349, 0x39d, """
        test:rax,rax jne:@419 mov:eax,[r14+0x10] mov:[rsp+0x120],eax
        movups:xmm0,[r14] movaps:[rsp+0x110],xmm0 movzx:eax,[rsp+0x178]
        mov:[rsp+0x10],eax movzx:eax,[rsp+0x170] mov:[rsp+8],eax
        lea:rdi,[rsp+0x30] lea:rdx,[rsp+0x110] mov:rsi,r15 mov:rcx,rbx mov:r8d,3 xor:r9d,r9d
    """, 'mode')
    require([h[x].operands[1].size for x in (0x369,0x375)] == [1,1], 'byte flags')
    block(h, 0x3a2, 0x3ab, 'cmp:[rsp+0x30],0x1a2 je:@419', 'mode join')
    require(all(not i.group(cs.CS_GRP_JUMP) and i.mnemonic != 'ret'
                for p,i in h.items() if 0x3ab <= p < 0x419), 'fallthrough')
    block(h, 0x419, 0x43c, """
        mov:[rsp+8],r13 mov:[rsp],r12 mov:[rsp+0x10],0 lea:rdi,[rsp+0x30]
        mov:rsi,r15 mov:rdx,r14 mov:rcx,rbx xor:r8d,r8d
    """, 'move join')


def compare_peer(c, data, reference):
    diff = {p for p, (x,y) in enumerate(zip(data,reference)) if x != y}
    layout, refs = set(), set()
    for p, i in c.items():
        if p in (0x17, 0x27, 0x113, 0x120):
            layout.update(range(p+i.disp_offset, p+i.disp_offset+i.disp_size))
        elif i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            refs.update(range(p+i.imm_offset, p+i.imm_offset+i.imm_size))
        elif i.disp_size and i.reg_name(i.operands[-1].mem.base) == 'rip':
            refs.update(range(p+i.disp_offset, p+i.disp_offset+i.disp_size))
    require(not (diff - refs - layout), 'unexplained peer difference')
    return (f'list={c[0x27].disp:#x}/{c[0x17].disp:#x} raw_diff={len(diff)}/1087 '
            f'call_or_rip={len(diff & refs)} layout={len(diff & layout)} other=0')


def main():
    body, slots = load()
    child(body)
    for addr in (0x35bf460,0x4556410,0x635de30,0x369a210,0x3693030):
        body(addr)
    for row in ROWS:
        a, key, helper, mode, move = row
        data, target = body(a), body(helper)
        require((len(data),len(target)) == (1087,1226), 'extents')
        body(mode)
        body(move)
        c, h = decode(a,data), decode(helper,target)
        bind(row,c,h,slots)
        print(f'{a:#x} collect@{a+0x2f4:#x}->{key:#x} key@{a+0x35a:#x}->{helper:#x} '
              f'mode3={mode:#x} move={move:#x} '
              + compare_peer(c, data, body(ROWS[0][0])))
    print('post-loop slots', *(f'{rip(c[p]):#x}->{slots[rip(c[p])]:#x}' for p in (0x37b,0x38e,0x397)))
    for off, reason in [(0x35f, 'loop'), (0x334, 'key arguments')]:
        corrupted = bytearray(data)
        i = c[off]
        corrupted[off+i.imm_offset] ^= 1
        try:
            bind(row, decode(a,bytes(corrupted)), h, slots)
        except ValueError as e:
            require(str(e) == reason, 'unexpected rejection')
            print(f'rejected {reason} immediate bit flip at {a+off+i.imm_offset:#x}')
        else:
            raise ValueError('accepted corruption')
    try:
        bind(row, c, decode(ROWS[1][2],body(ROWS[1][2])), slots)
    except ValueError as e:
        require(str(e) == 'move peer', 'wrong rejection')
        print('rejected mismatched consumer by move peer')
    else:
        raise ValueError('accepted peer')


if __name__ == '__main__':
    main()
