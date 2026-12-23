# SPDX-License-Identifier: MIT
"""Static raw-tag-2 path witness. No node execution or instruction rewriting."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import load_image

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OLD = ROOT / 'research/work-items/RE-007-i3916-assets-l1map-key-chain'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(va, size):
    pos = image.offset(va)
    return image.blob[pos:pos+size]


def body(va, size):
    require(image.exact_fde(va) == (va, va+size), hex(va))
    return read(va, size)


def decode(va, size):
    code = {i.address: i for i in md.disasm(body(va, size), va)}
    require(sum(i.size for i in code.values()) == size, 'incomplete decode')
    return code


def line(i):
    return (i.mnemonic + ' ' + i.op_str).replace(' ptr ', ' ').replace(' + ', '+').replace(', ', ',').strip()


def sequence(trace, words):
    require('|'+words+'|' in '|'+ '|'.join(trace)+'|', words)


def rip(i):
    m = i.operands[-1].mem
    require(m.base == cs.x86.X86_REG_RIP, 'expected RIP relative')
    return i.address + i.size + m.disp


def direct(code, dest):
    return [i for i in code.values() if i.mnemonic == 'call' and
            i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == dest]


def table_edge(base, data, code):
    target = base + struct.unpack('<i', data)[0]
    require(target in code and line(code[target]) == 'mov rcx,qword [r8+0x58]', 'wrong action arm')
    return target


def path(start, size, helpers, registry):
    code = decode(start, size)
    # Successful lookup, both maps in range, exactly one extra map,
    # enabled row, owner equality, nonempty vector, first parser success.
    decisions = iter([1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1])
    trace, calls, tables, raw = [], [], [], bytearray()
    pc = start
    seen = set()
    while pc not in seen:
        seen.add(pc)
        i = code[pc]
        raw.extend(i.bytes)
        pc += i.size
        s = line(i)
        if i.mnemonic == 'lea' and 'rip' in s:
            base = rip(i)
            tables.append(base)
            s = 'lea '+i.op_str.split(',')[0]+',table'
        elif i.mnemonic == 'jmp' and i.op_str in ('rcx', 'rsi'):
            data = read(base+2*4, 4)
            if i.op_str == 'rcx':
                pc = table_edge(base, data, code)
                try:
                    table_edge(base, read(base+3*4, 4), code)
                except ValueError as error:
                    require(str(error) == 'wrong action arm', 'unexpected rejection')
                else:
                    raise ValueError('wrong tag entry accepted')
            else:
                pc = base + struct.unpack('<i', data)[0]
        elif i.group(cs.CS_GRP_JUMP):
            dest = i.operands[0].imm
            require(dest in code, 'branch outside dispatcher')
            taken = i.mnemonic == 'jmp' or next(decisions)
            if taken:
                pc = dest
            s = i.mnemonic + (' T' if taken else ' F')
        elif i.mnemonic == 'call':
            target = rip(i) if 'rip' in s else i.operands[0].imm
            calls.append((i.address, target))
            s = 'call ' + str(len(calls))
        trace.append(s)
    require(next(decisions, None) is None and line(code[pc]) == 'cmp qword [rsp+0x30],rbp', 'loop edge')
    it, collect, extend, parser, _ = helpers
    require([t for _, t in calls] == [0x64e6a68, it, it, collect, it, extend, parser], 'call chain')
    require(len(direct(code, collect)) == len(direct(code, extend)) == 1, 'collector/extend xrefs')
    # Contiguous checks include indirect table indexing and the vector lifetime.
    for words in [
        'movzx r12d,byte [rcx]|mov ebp,8|lea rax,table|movsxd rcx,dword [rax+r12*4]|add rcx,rax|mov qword [rsp+0x10],r8|jmp rcx|mov rcx,qword [r8+0x58]|cmp rcx,0x64|jbe T',
        f'mov qword [rsp+0x50],rsi|add rsi,{registry:#x}|mov rdx,qword [r8+0x50]',
        'call 1|movzx r13d,word [rsp+0x70]|cmp r13d,0x1a2|jne F|mov rax,qword [rsp+0x10]|lea r15,[rax+8]|cmp qword [rax+0x20],0x2710|ja F|mov rax,qword [rsp+0x78]|mov qword [rsp+0x308],rax|lea rdi,[rsp+0x70]',
        'mov rsi,r15|call 2|mov rax,qword [rsp+0x10]|lea r15,[rax+0x28]|cmp qword [rax+0x40],0x2710|ja F|lea rdi,[rsp+0x138]',
        'mov rsi,r15|call 3|mov rax,qword [rsp+0xb0]|mov qword [rsp+0x130],rax',
        'movdqa xmmword [rsp+0xf0],xmm0|lea rdi,[rsp+0x190]|lea rsi,[rsp+0xf0]',
        'call 4|mov rax,qword [rsp+0x10]|mov rbx,qword [rax+0x70]|cmp rbx,0x2710|jbe T|test rbx,rbx|movabs r14,0x8000000000000000|je F|mov rax,qword [rsp+0x10]|mov r13,qword [rax+0x68]|cmp qword [r13+0x18],0x2710|ja F|shl rbx,5|add rbx,-0x20|lea rbp,[rsp+0x250]|lea rdi,[rsp+0x70]|mov rsi,r13|call 5',
        'lea rdi,[rsp+0x190]|mov rsi,rbp|call 6|test rbx,rbx|je T|mov r15,qword [rsp+0x190]|mov r13,qword [rsp+0x198]|mov rax,qword [rsp+0x1a0]|mov qword [rsp+0x30],rax',
        'mov esi,r12d|lea rdi,table|movsxd rsi,dword [rdi+rsi*4]|add rsi,rdi|mov rbx,qword [rsp+0x308]|jmp rsi|mov cl,9|jmp T',
        'cmp eax,0xffff|je T|mov qword [rsp+0x38],r15|mov qword [rsp+0x308],rbx|mov r12,qword [rbx+0x50]|shl qword [rsp+0x30],3|xor ebp,ebp|lea r15,[rsp+0x70]|cmp qword [rsp+0x30],rbp|je F|mov rbx,r13|mov rdx,qword [r13+rbp]|mov rdi,r15|mov rsi,qword [rsp+0x50]|call 7|movzx r13d,word [rsp+0x70]|cmp r13d,0x1a2|jne F|mov rax,qword [rsp+0x78]|add rbp,8|cmp qword [rax+0x50],r12|mov r13,rbx|je T'
    ]:
        sequence(trace, words)
    # Between argument setup and calls only cleanup flags are written.
    for number, arg in [(2,'lea rdi,[rsp+0x70]'), (3,'lea rdi,[rsp+0x138]'),
                        (4,'lea rsi,[rsp+0xf0]')]:
        end = trace.index('call '+str(number))
        begin = max(j for j in range(end) if trace[j] == arg)
        for op in trace[begin+1:end]:
            require(op.startswith(('mov al,','mov bl,','mov r13b,','mov r14b,',
                                   'mov dword [rsp+','mov rsi,r15')), 'argument clobber')
    for index, dst in [(3, 0xf0), (5, 0x250)]:
        pos = trace.index('call '+str(index))
        copy = trace[pos+1:pos+11]
        for n in range(4):
            op, store = ('movdqu', 'movdqa') if n < 3 else ('movups', 'movaps')
            require(copy[2+n] == f'{op} xmm{n},xmmword [rsp+{0x70+n*16:#x}]' and
                    copy[9-n] == f'{store} xmmword [rsp+{dst+n*16:#x}],xmm{n}', 'descriptor copy')
        require(copy[:2] == ['mov rax,qword [rsp+0xb0]', f'mov qword [rsp+{dst+64:#x}],rax'], 'descriptor tail')
    # Fallthrough of the final equality branch is the mismatch status.
    mismatch = code[i.address+i.size]
    require(line(mismatch) == 'mov r13w,0xf8', 'PDI status')
    parser_code = decode(parser, 462)
    sequence(list(map(line, parser_code.values())),
             f'mov r14,qword [rdx+0x10]|cmp r14,0x64|ja {parser+0xec:#x}|add rsi,{registry:#x}|mov r15,qword [rdx+8]')
    require(line(parser_code[parser+0xec]) == 'mov ax,0x158', 'length status')
    print(f'{start:#x}+{size} tables', *(hex(t) for t in tables), 'registry', hex(registry))
    print('calls', ' '.join(f'{a:x}->{t:x}' for a,t in calls), f'loop={pc:x} mismatch={mismatch.address:x}')
    print('path', len(trace), len(raw), hashlib.sha256(raw).hexdigest(), 'parser', read(parser+17,25).hex())
    return raw, [s.replace(f'add rsi,{registry:#x}', 'add rsi,registry') for s in trace]

image = load_image(expected=SHA)
print(SHA, cs.__version__)
a = (0x2d55b30, 0x22b2a70, 0x2317530, 0x2c66560, 0x238b800)
b = (0x4da3a70, 0x5aca580, 0x5b2bee0, 0x55e59a0, 0x5137a30)
c = (*b[:3], 0x55e57d0, b[4])
paths = [path(0x2c47660,23689,a,0x7c0), path(0x55aca20,23803,b,0x1330), path(0x55b2720,23803,c,0x7c0)]


def different(x, y):
    require(len(x) == len(y), 'different extents')
    return {j for j, (u,v) in enumerate(zip(x,y)) if u != v}


def binding(helpers, record):
    it, collect, extend, _, tree = helpers
    iterator = body(it, 191)
    chain = decode(collect, 1418)
    more = decode(extend, 292)
    step = decode(tree, 535)
    captured = body(collect, 1418)
    offset = record['source_offset']
    built = (OLD/'bodies.bin').read_bytes()[offset:offset+1418]
    require(record['start'] == collect and hashlib.sha256(built).hexdigest() ==
            record['source_body_sha256'], 'prior object')
    fields, tree_fields = set(), set()
    sites = []
    for r in record['relocations']:
        off = r['offset']
        require(r['width'] == 4 and r['addend'] == -4 and r['kind'] in (4,9), 'relocation')
        span = set(range(off,off+4))
        fields.update(span)
        target = collect+off+4+struct.unpack_from('<i',captured,off)[0]
        require(target == int(r['resolved'],16), 'relocation target')
        if '3V40' in r['symbol']:
            require('4next' in r['symbol'] and target == tree, 'child next')
            tree_fields.update(span)
            sites.append(collect+off-1)
    diff = different(built, captured)
    hits = direct(chain, tree)
    ext = direct(more, tree)
    require(len(fields)==44 and not diff-fields and len(sites)==4 and
            sites == [i.address for i in hits] and len(ext)==1, 'shared next sites')
    for i, reg in zip(hits, ['r14','r14','rbp','rbp']):
        require(line(chain[i.address+i.size]) == f'mov {reg},rax', 'key return')
    require(sum(line(i) == 'lea rcx,[r14+0x30]' for i in chain.values()) == 2 and
            sum(line(i) == 'lea rax,[rbp+0x30]' for i in chain.values()) == 2, 'ring strides')
    for s in ['mov qword [rsp+0x20],rdi', 'mov qword [rax],r14','mov qword [rbx+r12*8],rbp',
              'mov rax,qword [rsp+0x18]|mov rcx,qword [rsp+0x20]|mov qword [rcx+0x10],rax|mov rax,rcx|movups xmm0,xmmword [rsp+8]|movups xmmword [rcx],xmm0']:
        sequence(list(map(line,chain.values())), s)
    sequence(list(map(line,more.values())), 'mov rcx,qword [r14+8]|mov qword [rcx+r15*8],rax|inc r15|mov qword [r14+0x10],r15')
    require(line(step[tree+0x1c1]) == 'lea rcx,[rax+rax*2]', 'tree projection')
    sequence(list(map(line,step.values())),
             'lea rcx,[rax+rax*2]|lea rax,[rdx+rcx*8]|add rax,8|lea rdx,[rdx+rcx*8+0x110]')
    print(f'{collect:#x} diff={len(diff)}/1418 outside=0 next={len(diff & tree_fields)}/16',
          ' '.join(f'{i.address:x}:{i.bytes.hex()}' for i in hits), f'extend={ext[0].address:x}->{tree:x}')
    print(f'key/value {tree+0x1c1:x}', read(tree+0x1c1,20).hex(), 'strides=24/24')
    return iterator, captured, body(extend,292), body(tree,535)


for raw, trace in paths[1:]:
    require(trace == paths[0][1], 'dispatch path differs')
    print('vs first raw differences',len(different(paths[0][0],raw)), 'of',len(raw))
records = json.loads((OLD/'records.json').read_text())['records']
left, right = binding(a, records[0]), binding(b, records[1])
for name, x, y in zip(('iter','collect','extend','tree'), left, right):
    print(name,'peer differences', len(different(x,y)), 'of',len(x))
print('PASS three raw-3 entries rejected in raw-2 table position')
