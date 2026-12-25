"""Static dataflow over the two transfer prefixes. No target execution."""
import hashlib
import itertools
import re
import subprocess as sp
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-010 #3919', sha(image), cs.__version__)
print(sp.check_output(['readelf', '-v'], text=True).splitlines()[0])
frames = sp.check_output(['readelf', '-wf', node], text=True)
fde = {int(a, 16): int(b, 16) for a,b in re.findall(r'FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)', frames)}
section = next(line.split() for line in sp.check_output(['objdump','-h',node],text=True).splitlines()
               if ' .text ' in line)
size, va, _, off = (int(s,16) for s in section[2:6])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
M = 2**64-1


def decode(start):
    end = fde[start]
    assert va <= start < end <= va+size
    raw = image[start-va+off:end-va+off]
    print('FDE', hex(start), hex(end), sha(raw))
    code = {i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in code.values()) == len(raw)
    return code


def listing(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


def reduce_prefix(code, start, stop, early, total, table, args):
    # Distinct synthetic object bases. Calls abstract lookup and row resolution.
    state,row,a,b,c,d = args
    S,T,O,P = 0x10000,0x20000,0x30000,0x40000
    r = dict(rdi=O,rsi=S,r8=a,r9=b,rsp=P,rdx=0x50000,rcx=0)
    mem = {S+total:state,T+56:row,P+8:c,P+16:d}
    out = bytearray([165]*16)
    events = []
    pc = start
    for _ in range(60):
        if pc == stop:
            break
        i = code[pc]
        pc += i.size
        op = i.mnemonic
        operands = i.operands

        def addr(o):
            assert o.type == X86_OP_MEM and not o.mem.index
            return r[i.reg_name(o.mem.base)] + o.mem.disp

        def read(o):
            if o.type == X86_OP_IMM:
                return o.imm & M
            if o.type == X86_OP_REG:
                return r[i.reg_name(o.reg)]
            return mem[addr(o)]

        def write(o,v):
            if o.type == X86_OP_REG:
                r[i.reg_name(o.reg)] = v
                return
            k = addr(o)
            if O <= k < O+16:
                out[k-O:k-O+o.size] = v.to_bytes(o.size,'little')
                events.append(('output', k-O, o.size))
            else:
                assert o.size == 8
                if k < P-0x1000:
                    events.append(k)
                mem[k] = v

        if op == 'push':
            r['rsp'] -= 8
        elif op == 'pop':
            r['rsp'] += 8
        elif op == 'mov':
            write(operands[0],read(operands[1]))
        elif op == 'lea':
            write(operands[0],addr(operands[1]))
        elif op in ('add','sub','inc'):
            x = read(operands[0])
            delta = 1 if op == 'inc' else read(operands[1])
            v = (x + (-delta if op == 'sub' else delta)) & M
            z = v == 0
            write(operands[0],v)
        elif op == 'cmove':
            if z:
                write(operands[0],read(operands[1]))
        elif op == 'call':
            dest = read(operands[0])
            events.append(dest)
            if dest == 0x4ef46d0:
                assert r['rsi'] == S+table and r['rdx'] == 0x50000
                temp = r['rdi']
            else:
                assert dest == 0x582c0a0 and r['rdi'] == temp
                r['rax'] = T
        elif op in ('test','cmp'):
            x,y = map(read,operands)
            z = (x & y == 0) if op == 'test' else x == y
        elif op in ('je','jne'):
            if z == (op == 'je'):
                pc = read(operands[0])
                assert pc in (stop,early)
        elif op == 'ret':
            assert r['rsp'] == P
            break
        else:
            raise ValueError(op)
    else:
        raise ValueError('unexpected path')
    done = pc != stop
    assert events == [S+total,0x4ef46d0,0x582c0a0,T+56] + (
        [('output',8,8),('output',0,2)] if done else [])
    return f'{mem[S+total]} {mem[T+56]} {int(done)} {out.hex()}'


cases = list(itertools.product([0, M-1, M], [0, M-1, M], [0,1,2,1<<32,M],
                               [0,1,M], [0,1,2,1<<32,M], [0,1,M]))
data = ''.join(' '.join(map(str,c))+'\n' for c in cases).encode()
actual = sp.check_output(['work/transfer3919/probe'],input=data)
for parent, sites, start, stop, early, total, table in [
        (0x5591630,[0x559195a,0x5591a42,0x5591b05],0x55806e0,0x558076f,0x5580a23,0x1620,0x1520),
        (0x5593810,[0x5593b3a,0x5593c22,0x5593ce5],0x5580d10,0x5580d9f,0x558136b,0xab0,0x9b0)]:
    caller = decode(parent)
    for site in sites:
        call = caller[site]
        assert call.mnemonic == 'call' and call.operands[0].imm == start
        listing(call)
        check = caller[site+call.size]
        assert check.mnemonic == 'cmp' and check.operands[1].imm == 0x1a2
        listing(check)
    code = decode(start)
    assert stop in code and early in code
    for pc,i in code.items():
        if pc < stop or pc >= early:
            listing(i)
            if i.mnemonic == 'ret':
                break
    def result(c):
        return reduce_prefix(code,start,stop,early,total,table,c)
    rows = [result(c) for c in cases]
    expected = ('\n'.join(rows)+'\n').encode()
    assert actual == expected
    print('cases',len(rows),'early',sum(s.split()[2]=='1' for s in rows),
          'input',sha(data),'target projection',sha(expected),'Rust',sha(actual))
    for i in [1,9,27,len(rows)-1]:
        print(cases[i],rows[i])
    for i in list(code.values()):
        if i.address >= stop:
            break
        if i.mnemonic != 'jne':
            continue
        assert i.bytes[0] == 0x75
        code[i.address] = next(md.disasm(bytes([0x74,i.bytes[1]]),i.address))
        assert result(cases[0]) != rows[0]
        print('rejected flipped equality',hex(i.address))
        break
    else:
        raise ValueError('missing control')
