"""Static differential over both complete spot builder FDEs and round."""
import collections
import hashlib
import random
import struct
import subprocess
import sys
sys.path.insert(0, "tools")
import re007_oracle_sum_115 as t

if not __debug__:
    raise SystemExit("requires assertions")
image = t.load_image()
rel = image.relative()
starts = (0x51821b0, 0x5182640)
rounding = 0x63efe40
maximum = 2**64-1
book, pairs, tokens, body, out, string = [t.HEAP_BASE+i*4096 for i in range(6)]


class Stop(Exception):
    pass


def raw(a,n):
    i = image.offset(a)
    return image.blob[i:i+n]


def setup(m):
    mem = m.memory
    def bind(slot, hook):
        mem.statics[slot] = rel[slot]
        m.slots[rel[slot]] = hook

    def fmt(m):
        dst, template, args = [m.regs[i] for i in (t.RDI,t.RSI,t.RDX)]
        assert template == 0x433517 and raw(template,3) == b'\xc0\xc0\0'
        prefix = mem.read(args,8)
        assert prefix in (0x45a124,0x45a1d0)
        assert mem.read(args+8,8)==rel[0x64dfee8]
        assert mem.read(args+24,8)==rel[0x64df6c8]
        label = raw(prefix,1)+str(mem.read(mem.read(args+16,8),8)).encode()
        mem.put_bytes(string,label)
        mem.put_bytes(dst,struct.pack("<3Q",len(label),string,len(label)))
        m.regs[t.RAX] = dst

    def malloc(m):
        assert m.regs[t.RDI]==9
        m.regs[t.RAX] = string

    def stop(name):
        raise Stop(name)

    for slot,name in [(0x64df620,'Pair'),(0x64df830,'Token'),(0x64df848,'Decimals')]:
        bind(slot,lambda m,name=name:stop(name))
    bind(0x64df6e8,fmt)
    bind(0x64df480,malloc)
    for slot in (0x64dfee8,0x64df6c8,0x64e1890):
        mem.statics[slot] = rel[slot]
    assert rel[0x64e1890]==rounding
    m.real |= {rounding}


def project(mem,p):
    sym = mem.bytes_at(mem.read(p+24,8),mem.read(p+32,8)).decode()
    data = mem.bytes_at(p,8+8*mem.read(p,8))
    if mem.read(p+48,1)!=2:
        data += mem.bytes_at(p+40,8)
    data += mem.bytes_at(p+48,1)+mem.bytes_at(p+56,63)
    return sym+" "+data.hex()


def trace(m,case):
    tag,n,base,quote,count,size,wei,side,series,*words = case
    mem = m.memory
    mem.reset(6*4096)
    mem.put_bytes(book,struct.pack("<6Q",n,pairs,n,count,tokens,count))
    for i in range(n):
        mem.put_bytes(pairs+32*i,struct.pack("<QQ",base,quote))
    for i in range(count):
        mem.put_bytes(tokens+344*i+72,bytes([size if not i else 7,wei if i else 9]))
    mem.put_bytes(body,struct.pack("<%dQ"%len(words),*words))
    def lookup(m):
        assert m.regs[t.RSI]==book+72 and m.regs[t.RDX]==base
        mem.put_bytes(m.regs[t.RDI],struct.pack("<QB",series,side))
    mem.statics[0x64e5a60] = rel[0x64e5a60]
    m.slots[rel[0x64e5a60]] = lookup
    try:
        assert m.run(starts[tag],{t.RDI:out,t.RSI:body,t.RDX:book})==out
    except Stop as e:
        return str(e)
    return project(mem,out)


def fixtures():
    rng = random.Random(3916)
    for tag in range(2):
        for i in range(512):
            words = [rng.getrandbits(64) for _ in range(11+tag*2)]
            j = 0 if tag else 2
            words[j] = i%3
            words[j+3] = 0 if i%4==0 else words[j+3]
            words[j+4] &= ~0xff0000
            words[j+4] |= (i%2)<<16
            if not tag:
                words[1] = i%2
            if i<256:
                words[j+2] = t.to_bits([59.99949,59.9995,60.,-1.,float('nan'),float('inf'),
                    float('-inf'),1e17,1e308,2**63/1000,119.9995][i%11])
            yield [tag,3,0,1,2,i%256 if i<256 else 0,255 if i<256 else i%256,
                   i%4,[0,42,maximum//10,maximum][(i//4)%4],*words]
        for n,b,q,c,s,w in [(0,0,1,2,0,1),(1,2,1,2,0,1),(1,0,2,2,0,1),
                             (1,0,1,2,2,1),(1,0,1,0,2,1),(1,0,1,2,1,1)]:
            for x in range(8):
                v = [0,x&1,t.to_bits(59.9995),x&2,0x010203,123]
                words = v+[x&4,maximum,0,0,1,2,3] if tag else [maximum,1]+v+[1,2,3]
                yield [tag,n,b,q,c,s,w,2,0,*words]


if __name__=='__main__':
    print(t.SHA256)
    for a in (*starts,rounding):
        start,end = image.exact_fde(a)
        rows = t.decode_range(image,start,end)
        print(hex(a),hex(end),len(rows),raw(a,end-a).hex())
    for a in (0x5a186b0,0x5a189a0,0x5a186bf,0x5a189af):
        assert a+5+int.from_bytes(raw(a+1,4),'little',signed=True)==starts[int(a in (0x5a186b0,0x5a189a0))]
        print(hex(a),raw(a,5).hex())
    for s in (0x64e1890,0x64e5a60,0x64df6e8,0x64dfee8,0x64df6c8,0x64df480,0x64df620,0x64df830,0x64df848):
        print(hex(s),hex(rel[s]))
    for a,n in [(0x7db4e1,9),(0x45a124,4),(0x45a1d0,4),(0x459a60,8),(0x458cd0,8),(0x450e60,16)]:
        print(hex(a),raw(a,n).hex())
    power = 1.
    for value in struct.unpack('<256d',raw(0x91b7c0,2048)):
        assert power==value
        power *= 10
    print('powers',hashlib.sha256(raw(0x91b7c0,2048)).hexdigest())
    cases = list(fixtures())
    request = ''.join(' '.join(map(str,c))+'\n' for c in cases)
    rust = subprocess.check_output([sys.argv[1]],input=request,text=True).splitlines()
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
    for pc in (0x518254b,0x5182a6d,0x5182572,0x5182a56):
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
    addr,length,_,label = next(x.split() for x in symbols.splitlines() if x.endswith('::spot::Tables::build'))
    offset = int(addr,16)-int(text[3],16)+int(text[5],16)
    code = binary[offset:offset+int(length,16)]
    print(json.dumps(dict(label=label,source_va=addr,file_offset=offset,size=len(code),
        sha256=hashlib.sha256(code).hexdigest(),compiler_hex=code.hex(),dependency=False,
        target=t.SHA256,source_sha256=hashlib.sha256(Path('src/node115-oracle-nested-keys/src/spot.rs').read_bytes()).hexdigest(),
        bodies=[dict(va=hex(a),size=image.exact_fde(a)[1]-a,sha256=hashlib.sha256(raw(a,image.exact_fde(a)[1]-a)).hexdigest(),
                     result='unmatched shared projection') for a in starts])))
