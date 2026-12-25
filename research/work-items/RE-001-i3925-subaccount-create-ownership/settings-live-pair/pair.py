"""MIT. Follow both indirect calls from the creation result to the write join."""
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'settings-dual-growth'))
from dual import (x, check, im, SHA, sp, state, base, child, trial, words,
                  cap, new, entry, get)

reader = 0x3c18260
owner = x.HEAP_BASE+60000
defaults = struct.pack('<4d',2,3,4,5)


def pair(cpu,n,source,target):
    events,header = trial(cpu,n,1)
    count = len(events)
    m,r = cpu.memory,cpu.regs
    m.statics[0x64e6a50] = im.relative()[0x64e6a50]
    cpu.real.add(reader)
    cpu.seen.clear()
    rows = m.read(base+8,8)
    end = rows+256*cap(n)
    index = m.bytes_at(new,18*n+16)
    m.put_bytes(base-72,defaults)
    m.put_bytes(sp-1024,b'\xcd'*2048)
    m.put_bytes(sp+0x90,words(418,37,owner+128,23)+child)
    r[x.RSP],r[x.R13],r[x.RBP] = sp,state,owner
    inputs = bytearray()
    for addr,mode in [(rows,source),(end,target)]:
        marker,kind = mode
        key = m.bytes_at(addr+232,20)
        if addr==rows:
            if marker==2:
                key = child[:19]+bytes([child[19]^1])
            if marker>=254:
                key = bytes([marker])*20
            m.put_bytes(owner,key)
        inputs.extend(key+struct.pack('<BI',marker,kind))
        payload = struct.pack('<13dIId',*range(6,19),kind,0x11223344,19)
        m.put_bytes(addr,words(256+marker)+payload)
    expected = bytearray(m.bytes_at(rows,end-rows+256))
    logical = subprocess.check_output([sys.argv[2]],input=inputs)
    calls = []
    pc = 0x285cbbe
    for _ in range(30000):
        if pc==0x285d01d:
            break
        if pc==reader:
            calls.append(m.bytes_at(r[x.RDX],20))
            check(r[x.RSI]==base-176,'state')
        if pc==0x285cc57:
            check(calls==[inputs[:20],child],'keys')
            physical = bytearray()
            for i,offset in enumerate([0x1b0,0x90]):
                buf = m.bytes_at(sp+offset,120)
                model = logical[117*i+1:117*(i+1)]
                active = model[104:108]!=bytes(4)
                check(buf[:40]==model[:40] and buf[104:108]+buf[112:]==model[104:],'fields')
                check(not active or buf[40:104]==model[40:104],'extra')
                physical.extend(buf)
            result = subprocess.check_output([sys.argv[3]],input=physical)
            write = result!=b'\xcd'*128
            if write:
                expected[-256:-128] = result
        cpu.seen.add(pc)
        pc = cpu.step(x.decode(cpu.read_code,pc))
    else:
        raise ValueError('join')
    check(get in cpu.seen and (entry in cpu.seen)==write,'decision')
    check((r[x.R12],r[x.R14])==(37,owner+128),'ownership')
    check(len(events)==count and m.bytes_at(base,72)==header and m.bytes_at(new,len(index))==index,'map')
    check(m.bytes_at(rows,len(expected))==expected,'rows')
    return int(write),inputs.hex(),expected[-256:-128].hex()


if __name__=='__main__':
    print(SHA,sys.version.split()[0])
    check(im.relative()[0x64e6a50]==reader,'slot')
    for start in (0x285c7e0,reader,get,entry):
        a,b = im.exact_fde(start)
        check(a==start,'FDE')
        print(hex(a),hex(b))
    for n in (4,16,64):
        for src in [(1,7),(3,0),(0,7),(2,7),(254,0),(255,0)]:
            for dst in [(1,7),(1,0),(0,7),(1,256)]:
                print(n,*pair(x.Machine(im),n,src,dst))
    for pc,old,bad,why in [(0x285cc32,0x30,0x2c,'keys'),(0x285cbdd,0xa0,0x98,'ownership')]:
        check(im.blob[im.offset(pc)]==old,'site')
        try:
            pair(x.Machine(im,{pc:bad}),16,(1,7),(1,0))
        except ValueError as e:
            check(str(e)==why,str(e))
            print('rejected',hex(pc),why)
        else:
            raise ValueError('survived')
