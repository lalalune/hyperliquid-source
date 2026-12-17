"""Differential of the filtered and live perpetual event builders."""
from pathlib import Path
import collections
import hashlib
import random
import runpy
import struct
import subprocess
import sys

spot = runpy.run_path(str(Path(__file__).resolve().parents[1]/'spot-status/check.py'))
t,image,raw,rel,Stop,rounding,book,pairs,body,out,string = (spot[k] for k in
    ('t','image','raw','rel','Stop','rounding','book','pairs','body','out','string'))
starts = (0x5181da0,0x5182b60)


def setup(m):
    def copy(m):
        dst,src,n = (m.regs[i] for i in (t.RDI,t.RSI,t.RDX))
        m.memory.copy(dst,src,n)
        m.regs[t.RAX] = dst

    def fail(name):
        raise Stop(name)

    def alloc(m):
        assert m.regs[t.RDI] in (1,3)
        m.regs[t.RAX] = string

    for slot,fn in [(0x64df480,alloc),(0x64df508,copy),
                    (0x64df830,lambda m:fail('Asset')),(0x64df848,lambda m:fail('Decimals'))]:
        m.memory.statics[slot] = t.MARK_BASE+slot
        m.slots[t.MARK_BASE+slot] = fn
    assert rel[0x64e1890]==rounding
    m.memory.statics[0x64e1890] = rounding
    m.real |= {rounding}


def project(mem,p):
    if not mem.read(p+32,8):
        assert mem.read(p+24,8)==1
        mem.write(p+24,8,p)
    return spot['project'](mem,p)


def trace(m,c):
    tag,count,market,d,*words = c
    mem = m.memory
    mem.reset(6*4096)
    mem.put_bytes(book,struct.pack('<3Q',count,pairs,count))
    mem.write(book+80,8,market)
    for i,name in enumerate([b'A',b'XYZ',b''][:count]):
        src = pairs+128+i*8
        mem.put_bytes(src,name)
        mem.put_bytes(pairs+i*32,struct.pack('<3Q',len(name),src,len(name)))
        mem.write(pairs+i*32+29,1,d)
    mem.put_bytes(body,struct.pack('<%dQ'%len(words),*words))
    try:
        assert m.run(starts[tag],{t.RDI:out,t.RSI:body,t.RDX:book})==out
    except Stop as e:
        return str(e)
    return project(mem,out)


def fixtures():
    yield [1,0,1,0,10000,0,0,0,0,0,0,1500000,0,0,0,0,0]
    yield [1,0,1,0,10000,0,0,0,0,0,1,1500000,0,0,0,0,0]
    rng = random.Random(3916)
    for tag in (0,1):
        for i in range(768):
            d = i%256 if i<512 else i%7
            v = [rng.getrandbits(64) for _ in range(11+tag*2)]
            j = 0 if tag else 2
            v[j] = 10000+i%3
            if i<256:
                v[j+3] = 0
            if not tag:
                v[1] = i%2
            v[j+4] = (v[j+4]&~0xff0000)|((i%2)<<16)
            if i<512:
                v[j+2] = t.to_bits([59.99949,59.9995,60.,-1.,float('nan'),float('inf'),
                    float('-inf'),1e17,1e308,2**63/1000,119.9995][i%11])
            yield [tag,3,1,d,*v]
        for key in (0,1,2,3,9999,10000,2**64-1):
            for market in (0,1):
                for x in range(8):
                    v = [key,x&1,t.to_bits(59.9995),x&2,0x010203,123]
                    words = v+[x&4,2**64-1,0,0,1,2,3] if tag else [2**64-1,1]+v+[1,2,3]
                    yield [tag,3,market,6,*words]

if __name__=='__main__':
    print(t.SHA256)
    for a in (*starts,rounding):
        start,end = image.exact_fde(a)
        rows = t.decode_range(image,start,end)
        print(hex(a),hex(end),len(rows),raw(a,end-a).hex())
    for a in (0x5a17f97,0x5a18357,0x5a17fb1,0x5a18371):
        assert a+5+int.from_bytes(raw(a+1,4),'little',signed=True)==starts[int(a in (0x5a17f97,0x5a18357))]
        print(hex(a),raw(a,5).hex())
    for s in (0x64e1890,0x64df480,0x64df830,0x64df848):
        print(hex(s),hex(rel[s]))
    for a,n in [(0x459a60,8),(0x4599a0,8),(0x450e60,16)]:
        print(hex(a),raw(a,n).hex())
    assert struct.unpack("<d",raw(0x4599a0,8))==(1e6,)
    power = 1.
    for value in struct.unpack('<256d',raw(0x91b7c0,2048)):
        assert power==value
        power *= 10
    print('powers',hashlib.sha256(raw(0x91b7c0,2048)).hexdigest())
    cases = list(fixtures())
    request = ''.join(' '.join(map(str,c))+'\n' for c in cases)
    rust = subprocess.check_output([sys.argv[1]],input=request,text=True).splitlines()
    assert rust[0].split()[0][50:66] == struct.pack("<d",1.5).hex() and rust[1]=="Asset"
    m = t.Machine(image)
    setup(m)
    counts = collections.Counter()
    for c,line in zip(cases,rust,strict=True):
        result = trace(m,c)
        assert line==result,(c,line,result)
        key = (c[0],result if ' ' not in result else 'ok')
        if not counts[key]:
            print(c,result)
        counts[key]+=1
    print(counts,hashlib.sha256('\n'.join(rust).encode()).hexdigest())
    for pc in (0x51820ff,0x5182f52,0x5182128,0x5182f61):
        row = t.decode(m.read_code,pc)
        bad = t.Machine(image,{row.next-1:raw(row.next-1,1)[0]^1})
        setup(bad)
        i = next(i for i,c in enumerate(cases) if c[0]==int(pc>=starts[1]) and trace(bad,c)!=rust[i])
        print('store displacement rejected',hex(pc),i)
    # A shared tagged implementation has no one-to-one window.
    import json
    from pathlib import Path
    binary = Path(sys.argv[1]).read_bytes()
    text = next(x.split() for x in subprocess.check_output(['objdump','-h',sys.argv[1]],text=True).splitlines() if ' .text ' in x)
    symbols = subprocess.check_output(['nm','-SC',sys.argv[1]],text=True)
    addr,length,_,label = next(x.split() for x in symbols.splitlines() if x.endswith('::perpetual::Market::build'))
    offset = int(addr,16)-int(text[3],16)+int(text[5],16)
    code = binary[offset:offset+int(length,16)]
    print(json.dumps(dict(label=label,source_va=addr,file_offset=offset,size=len(code),
        sha256=hashlib.sha256(code).hexdigest(),compiler_hex=code.hex(),dependency=False,
        target=t.SHA256,source_sha256=hashlib.sha256(Path('src/node115-oracle-nested-keys/src/perpetual.rs').read_bytes()).hexdigest(),
        bodies=[dict(va=hex(a),size=image.exact_fde(a)[1]-a,sha256=hashlib.sha256(raw(a,image.exact_fde(a)[1]-a)).hexdigest(),
                     result='unmatched shared projection') for a in starts])))
