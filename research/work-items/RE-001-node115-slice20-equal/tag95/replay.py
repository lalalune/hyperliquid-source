"""Static dataflow over tag 95. No target execution."""
import runpy
import struct
from itertools import product
from pathlib import Path
import subprocess

folder = Path(__file__).resolve().parent
p = runpy.run_path(str(folder.parent/'optional-tail/predicates.py'))
b, md, check = p['data'], p['md'], p['require']
print(p['base']['SHA'], p['cs'].__version__, flush=True)
frames = subprocess.check_output(['readelf','-wf',p['base']['NODE']],text=True)
for pair in ['5378220..000000000537aa59','4e079e0..0000000004e07b6f']:
    line, = [s for s in frames.splitlines() if 'pc=000000000'+pair in s]
    print(line, flush=True)
check(p['routes'][95] == 0x537933a)
print('95', b[0x922254:0x922258].hex(), hex(p['routes'][95]), flush=True)
def decode():
    code = {}
    for start,end in [(0x537933a,0x53793a5),(0x5379d24,0x5379d60),(0x53793fa,0x5379416)]:
        for i in md.disasm(bytes(b[start-4096:end-4096]),start):
            code[i.address] = i
        check(i.address+i.size == end)
    lea = code[0x5379381]
    table = lea.address+lea.size+lea.operands[1].mem.disp
    check(table == 0x922334)
    targets = [table+x for x in struct.unpack_from('<6i',b,table)]
    check(targets == [0x5379d24,0x5379391,0x5379d45,0x53786c0,0x53786c0,0x5379391])
    return code, targets

code, targets = decode()
for k,v in enumerate(targets):
    off = 0x922334+4*k
    print(k,hex(off),b[off:off+4].hex(),hex(v), flush=True)
for va,i in code.items():
    print(hex(va),i.bytes.hex(),i.mnemonic,i.op_str, flush=True)
seen = set()
def decide(a,b,reply):
    regs = {'r13':-8,'rsp':32-16}
    memory = a+b
    pc,called = 0x537933a,False
    mask = (1<<64)-1
    while pc not in (0x53786c0,0x5379d60):
        seen.add(pc)
        i = code[pc]
        pc += i.size
        m,o = i.mnemonic,i.operands
        def val(x):
            if x.type == 2:
                return x.imm & mask
            if x.type == 1:
                name = i.reg_name(x.reg)
                return regs['rax'] & 255 if name == 'al' else regs['rax' if name == 'eax' else name]
            t = x.mem
            loc = (pc if i.reg_name(t.base)=='rip' else regs[i.reg_name(t.base)])+t.disp
            if t.index:
                loc += regs[i.reg_name(t.index)]*t.scale
            if m == 'lea':
                return loc & mask
            if m == 'movsxd':
                return struct.unpack_from('<i',p['data'],loc)[0]
            check(0 <= loc <= 64-x.size)
            return int.from_bytes(memory[loc:loc+x.size],'little')
        dst = {'eax':'rax','ecx':'rcx'}.get(i.reg_name(o[0].reg),i.reg_name(o[0].reg))
        if m in ('mov','lea','movabs','movzx','movsxd','movd','movdqu'):
            regs[dst] = val(o[1])
        elif m == 'dec':
            regs[dst] = (regs[dst]-1)&mask
        elif m == 'add':
            regs[dst] += val(o[1])
        elif m == 'cmp':
            x,y = map(val,o)
        elif m == 'cmovbe':
            if x <= y:
                regs[dst] = val(o[1])
        elif m == 'pcmpeqb':
            diff = val(o[0]) ^ val(o[1])
            regs[dst] = sum((255 << j) for j in range(0,128,8) if not (diff>>j)&255)
        elif m == 'pand':
            regs[dst] &= val(o[1])
        elif m == 'pmovmskb':
            bits = val(o[1])
            regs[dst] = sum(((bits>>(8*j+7))&1)<<j for j in range(16))
        elif m == 'call':
            check((val(o[0]),regs['rdi'],regs['rsi']) == (0x4e079e0,0,32))
            regs['rax'],called = reply,True
        elif m == 'test':
            x,y = val(o[0]) & val(o[1]),0
        elif m == 'nop':
            continue
        elif {'ja':lambda:x>y,'je':lambda:x==y,'jne':lambda:x!=y,'jmp':lambda:True}[m]():
            pc = val(o[0])
    return pc == 0x53786c0,called

high = 1<<63
words = [0,1,high-1,*range(high,high+9),high+2**40+1,2**64-1]
rows = bytearray()
for x,y in product(words,repeat=2):
    a = x.to_bytes(8,'little')+bytes(range(24))
    for j,reply in product([None,*range(8,32)], [0,1,128]):
        other = bytearray(y.to_bytes(8,'little')+a[8:])
        if j is not None:
            other[j] ^= 128
        rows.extend(a+other+bytes([reply,*decide(a,other,reply)]))
check(seen == code.keys())
print('visited',len(seen),'of',len(code), flush=True)
p['check'](folder,'tag95',rows)
for off in [0x922334,0x922348,0x5379384-4096,0x5379359-4096,0x5379d4f-4096,0x5379d39-4096]:
    b[off] ^= 1
    try:
        alt,_ = decode()
        check([(v.mnemonic,v.op_str) for v in alt.values()] == [(v.mnemonic,v.op_str) for v in code.values()])
    except (ValueError,KeyError):
        print('rejected file offset xor 1',hex(off), flush=True)
    else:
        raise ValueError(off)
    finally:
        b[off] ^= 1
