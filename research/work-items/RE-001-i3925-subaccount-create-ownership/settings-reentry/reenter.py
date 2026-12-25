"""MIT. Read the installed child and use that result at the comparison join."""
import sys
import subprocess
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'settings-dual-growth'))
from dual import (x, check, im, SHA, sp, state, base, child, actor, trial,
                  cap, new, entry, reserve, grow, get)

reader = 0x3c18260
key,out = x.HEAP_BASE+60000,x.HEAP_BASE+60100


def sequence(cpu,n,retry,same):
    events,header = trial(cpu,n,retry,same)
    count = len(events)
    m = cpu.memory
    rows = m.read(base+8,8)
    k = cap(n)
    ptr = rows+256*k
    expected = bytearray(m.bytes_at(rows,256*(k+1)))
    index = m.bytes_at(new,18*n+16)
    m.put_bytes(key,child)
    trace = []
    for value in values:
        m.put_bytes(out,b'\x77'*120)
        cpu.seen.clear()
        check(cpu.run(reader,{x.RDI:out,x.RSI:base-176,x.RDX:key})==out,'return')
        current = m.bytes_at(out,120)
        saved = expected[-248:-128]
        active = saved[104:108]!=bytes(4)
        check(get in cpu.seen and (0x3c182e9 in cpu.seen)==active,'tag path')
        check(current[:40]==saved[:40] and current[104:]==saved[104:108]+b'\x77'*4+saved[112:],'read')
        check(not active or current[40:104]==saved[40:104],'active')
        result = subprocess.check_output([sys.argv[2]],input=value+current)
        write = result!=b'\xcd'*128
        if write:
            expected[-256:-128] = result
        m.put_bytes(sp-1024,b'\xcd'*2048)
        m.put_bytes(sp+32,child)
        m.put_bytes(sp+0x1b0,value)
        m.put_bytes(sp+0x90,current)
        cpu.regs[x.RSP],cpu.regs[x.R13] = sp,state
        cpu.seen.clear()
        pc = 0x285cc57
        for _ in range(20000):
            if pc==0x285d01d:
                break
            cpu.seen.add(pc)
            pc = cpu.step(x.decode(cpu.read_code,pc))
        else:
            raise ValueError('join')
        check((entry in cpu.seen)==write and (0x26fe590 in cpu.seen)==write,'decision')
        check(not write or cpu.regs[x.RAX]==ptr,'hit')
        check(not {reserve,grow} & cpu.seen and len(events)==count,'allocation')
        check(m.bytes_at(base,72)==header and m.bytes_at(new,len(index))==index,'table')
        check(m.bytes_at(rows,len(expected))==expected,'records')
        trace.append(int(write))
    return trace


print(SHA,sys.version.split()[0])
for start in (reader,get,0x285c7e0,entry,0x26fe590):
    a,b = im.exact_fde(start)
    check(a==start,'start')
    print(hex(a),hex(b))
off = actor[:104]+bytes(8)+actor[112:]
hidden = off[:40]+bytes(64)+off[104:]
values = [actor,off,hidden,hidden[:104]+actor[104:],actor,actor]
for value in values:
    print(value.hex())
for n in (4,8,16,32,64):
    for retry in (0,1):
        for same in (False,True):
            trace = sequence(x.Machine(im),n,retry,same)
            check(trace==[0,1,0,1,1,0],'sequence')
            print(n,retry,same,trace)
for pc,old,bad,reason in [(0x3c18357,120,112,'read'),(0x285cd15,248,252,'decision')]:
    check(im.blob[im.offset(pc)]==old,'site')
    try:
        sequence(x.Machine(im,{pc:bad}),16,1,False)
    except ValueError as e:
        check(str(e)==reason,'control')
        print('rejected',hex(pc),reason)
    else:
        raise ValueError('survived')
