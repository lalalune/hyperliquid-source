"""Compose the three static target projections with right-side cleanup."""
from pathlib import Path
from collections import Counter
import runpy
import struct
import sys
import subprocess as sp

family = Path(__file__).resolve().parents[1]
tag = runpy.run_path(str(family/'tag95/replay.py'))
headers = runpy.run_path(str(family/'tag95-headers/replay.py'))
records = runpy.run_path(str(family/'tag95-records/replay.py'))
md, data, sha = (records[k] for k in ('md','data','sha'))
code = records['decode'](records['target'])
frames = [s for s in headers['frames'].splitlines() if ' FDE ' in s]
for start,end in [(0x53dbda0,0x53dc0ab),(0x53dc0b0,0x53dc16b),(0x51dcbd0,0x51dcf7a),
                  (0x635de30,0x635ded5),(0x1680c10,0x1680c29),(0x1680e60,0x1680e72)]:
    line, = [s for s in frames if f'pc={start:016x}..{end:016x}' in s]
    print(line)

def block(start,end):
    body = {}
    for i in md.disasm(data[start-4096:end-4096],start):
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        body[i.address] = i
    if not (i.address+i.size==end):
        raise AssertionError()
    return body

def rip(i):
    return i.address+i.size+i.operands[-1].mem.disp

rel = sp.check_output(['readelf','-Wr',records['node']],text=True).splitlines()
for slot,dest in [(0x64df4a0,0x635de30),(0x64df830,0x1680c10),(0x64df730,0x1680e60),
                  (0x64a3718,0x43a956),(0x64a2068,0x43a956)]:
    line, = [s for s in rel if s.startswith(f'{slot:016x} ')]
    if not ('R_X86_64_RELATIVE' in line and int(line.split()[-1],16)==dest):
        raise AssertionError()
    print(line)
for loc,expected in [(0x64a3718,(534,47)),(0x64a2068,(161,36))]:
    raw = data[loc-8192:loc-8192+24]
    _,n,l,c = struct.unpack('<QQII',raw)
    path = data[0x43a956:0x43a956+n]
    if not ((l,c)==expected and path.endswith(b'/btree/navigate.rs')):
        raise AssertionError()
    print(hex(loc),raw.hex(),path,l,c)
for site,loc in [(0x4e5665a,0x64a3718),(0x4e56669,0x64a3718),(0x4e56678,0x64a2068),(0x4e56685,0x64a3718)]:
    body = block(site-7,site+6)
    if not (rip(body[site-7])==loc and rip(body[site])==0x64df830):
        raise AssertionError()
panic = block(0x1680c10,0x1680c29)
addr = rip(panic[0x1680c17])
if not (rip(panic[0x1680c23])==0x64df730):
    raise AssertionError()
print(hex(addr),data[addr:addr+panic[0x1680c1e].operands[-1].imm])
caller = block(0x5379d60,0x5379d89)
if not (caller[0x5379d60].op_str=='rdi, [rsp + 8]' and caller[0x5379d65].operands[0].imm==0x53dbda0):
    raise AssertionError()
drop = block(0x53dbda0,0x53dbdce)
if not (drop[0x53dbda7].operands[1].imm==20):
    raise AssertionError()
table = rip(drop[0x53dbdbe])
slot = table+(95-20)*4
dest = table+struct.unpack_from('<i',data,slot)[0]
print(hex(slot),data[slot:slot+4].hex(),hex(dest))
if not (dest==0x53dbf19):
    raise AssertionError()
tail = block(dest,dest+16)
if not (tail[dest].op_str=='rdi, 8' and tail[dest+11].operands[0].imm==0x53dc0b0):
    raise AssertionError()
cleanup = block(0x53dc0b0,0x53dc16b)
if not (rip(cleanup[0x53dc123])==0x64df4a0):
    raise AssertionError()
if not (cleanup[0x53dc156].operands[0].imm==0x51dcbd0):
    raise AssertionError()
if not (cleanup[0x53dc161].operands[0].imm==0x53dc150):
    raise AssertionError()

high = 1<<63
mask = 2*high-1
visited = set()
def handoff(right,body):
    regs = dict(rdi=32,rsp=1024,r14=5,rbx=6)
    mem = {32+8*j:v for j,v in enumerate(right)}
    def val(arg):
        if arg.type==1:
            return regs[i.reg_name(arg.reg)]
        if arg.type==2:
            return arg.imm&mask
        return mem[address(arg)]
    def address(arg):
        return regs[i.reg_name(arg.mem.base)]+arg.mem.disp
    pc = 0x53dc0b0
    while True:
        visited.add(pc)
        i = body[pc]
        pc += i.size
        op,args = i.mnemonic,i.operands
        if 'nop' in op:
            continue
        if op=='ret':
            return (i.address,)
        a = args[0]
        if op=='call':
            if not (regs['rdi']==regs['rsp']+80 and regs['rsi']==regs['rsp']+8):
                raise AssertionError()
            slots = [regs['rsi']+8*j for j in range(9)]
            return (val(a),sum(1<<j for j,s in enumerate(slots) if s in mem),
                    *(mem.get(s,0) for s in slots))
        if op=='jmp' and a.type==3:
            if not (rip(i)==0x64df4a0):
                raise AssertionError()
            return (0x635de30,regs['rdi'],regs['rsi'],regs['rdx'])
        dst = i.reg_name(a.reg) if a.type==1 else None
        if dst and dst.startswith('e'):
            dst = 'r'+dst[1:]
        if op in ('mov','movabs'):
            if dst:
                regs[dst] = val(args[1])
            else:
                mem[address(a)] = val(args[1])
        elif op=='lea':
            regs[dst] = address(args[1])
        elif op=='push':
            regs['rsp'] -= 8
            mem[regs['rsp']] = val(a)
        elif op=='sub':
            regs[dst] -= val(args[1])
        elif op=='xor':
            if not (args[1].reg==a.reg):
                raise AssertionError()
            regs[dst] = 0
        elif op=='shl':
            regs[dst] = (val(a)<<val(args[1]))&mask
        elif op=='cmp':
            x,y = map(val,args)
        elif op=='test':
            x,y = val(a)&val(args[1]),0
        elif op.startswith('j'):
            if {'je':x==y,'jne':x!=y,'jae':x>=y,'jmp':True}[op]:
                pc = val(a)
        else:
            raise ValueError(op)

def inputs():
    words = [0,1,high-1,*range(high,high+9),mask]
    for a in words:
        for b in words:
            for byte in (None,*range(8,32)):
                left = (a,0,0,0)
                right = bytearray(struct.pack('<4Q',b,0,0,0))
                if byte is not None:
                    right[byte] ^= 128
                yield left,struct.unpack('<4Q',right),bytes(512)
    # Count mismatch never touches the supplied invalid base.
    for w in (0,1,1<<59,high-1,high,high+3,mask):
        yield (3,mask,0,2),(w,mask,7,3),b''
    def header(state):
        if state[0]==1:
            return (high,state[2],state[3],state[8])
        if state[0]==0:
            return (high,0,0,state[8])
        if state[3]==256:
            return (5,256,3,5)
        return (8,32,0,(state[2]-32)//32)
    for a,b,image in records['fixtures']():
        if a[0]==0 and a[8] or b[0]==0 and b[8]:
            continue
        yield header(a),header(b),image

def project(a,b,image):
    left,right = struct.pack('<4Q',*a),struct.pack('<4Q',*b)
    matched,called = tag['decide'](left,right,0)
    if called:
        states,reply = headers['evaluate'](headers['t'],headers['start'],a+b,0,set())
        if states:
            answer = records['decide'](code,states[:9],states[9:],image,seen)
            if answer>1:
                return (answer,)
            _,reply = headers['evaluate'](headers['t'],headers['start'],a+b,answer,set())
        matched,_ = tag['decide'](left,right,reply)
    return (0x53786c0,) if matched else handoff(b,cleanup)

seen = set()
rows,expected = bytearray(),bytearray()
counts = Counter()
samples = {}
for a,b,image in inputs():
    result = project(a,b,image)
    counts[hex(result[0])] += 1
    rows.extend(struct.pack('<9Q',len(image),*a,*b)+image)
    expected.extend(struct.pack('<11Q',*result,*([0]*(11-len(result)))))
    if result[0] in (0x635de30,0x51dcbd0,0x53dc16a):
        samples[b] = result
actual = sp.check_output([Path(sys.argv[1]).parent/'fixtures'],input=rows)
if actual!=expected:
    for j in range(0,len(expected),88):
        if actual[j:j+88]!=expected[j:j+88]:
            raise ValueError(j//88,actual[j:j+88].hex(),expected[j:j+88].hex())
    raise ValueError('length')
print('joined PASS',sum(counts.values()),counts,'record PCs',len(seen),'cleanup PCs',len(visited))
print('input sha256',sha(rows),'result sha256',sha(actual))
for pos in (0x53dc11c,0x53dc120,0x53dc0d9,0x53dc13b,0x53dc10c):
    raw = bytearray(data[0x53dc0b0-4096:0x53dc16b-4096])
    raw[pos-0x53dc0b0] ^= 8 if pos!=0x53dc120 else 1
    alt = {i.address:i for i in md.disasm(raw,0x53dc0b0)}
    for b,result in samples.items():
        if handoff(b,alt)!=result:
            print('detected',hex(pos),b)
            break
    else:
        raise ValueError(hex(pos))
