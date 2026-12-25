#!/usr/bin/env python3
"""Build original, short Zstd v0.1..v0.7 codec inputs from public wire formats."""
import sys

SEED = b"AbCdEfGh"
OTHER = b"98xy7654"
PREFIX = b"history:"
END = b"\xc0\0\0"
MODERN = bytes.fromhex("28b52ffd2003190000414243")
SKIP = bytes.fromhex("502a4d1803000000616263")
H = {1:b"",2:b"",3:b"",4:b"\0",5:b"\0",6:b"\0",7:b"\0\0"}

def frame(v, *blocks, header=None, end=END):
    magic = 0x1eb52ffd if v==1 else 0xfd2fb520+v
    return magic.to_bytes(4,'little')+(H[v] if header is None else header)+b''.join(blocks)+end

def block(t, payload, count=None):
    n = len(payload) if count is None else count
    return ((t<<22)+n).to_bytes(3,'big')+payload

def literals(v, text, rle=False):
    n = len(text)
    assert n<32 and (not rle or text==text[:1]*n)
    body = text[:1] if rle else text
    if v==1:
        return block(1+rle,body,n)
    if v<=4:
        return ((n<<2)+1+rle).to_bytes(3,'little')+body
    return bytes([0x80+(rle<<6)+n])+body

def compressed(v, text=SEED, ll=8, dist=8, ml=16, n=1, rle=False, reuse=False):
    """Only constant-symbol LL/OF/ML tables. dist=None selects first repeat code."""
    assert 0<=ll<=15 and 4<=ml<=34 and n*ll<=len(text)
    if dist is None:
        of=bits=tail=0
    elif v<=5:
        bits=dist.bit_length()-1
        of=bits+1
        tail=dist-(1<<bits)
    else:
        of=bits=(dist+3).bit_length()-1
        tail=dist+3-(1<<bits)
    marker=1
    for _ in range(n):
        marker=marker<<bits|tail
    stream=marker.to_bytes((marker.bit_length()+7)//8,'little')
    tables=bytes([ll,of,ml-(4 if v<=5 else 3)])
    if v<=4:
        seq=n.to_bytes(2,'little')+b"\xa8\0"+tables+stream
    elif n==0:
        seq=b"\0"
    elif reuse:
        assert v>=6
        seq=bytes([n,0xa8])+stream
    else:
        seq=bytes([n,0x54])+(b"\0" if v==5 else b"")+tables+stream
    return block(0,literals(v,text,rle)+seq)

# A 1-bit 0/1 alphabet. Every Huffman stream has a stop marker.
WEIGHTS = b"\xf2"
# FSE tableLog 5, normalized counts [16,16]. Low nibble 0, then 17/31.
TABLES = ((17<<4)|(31<<9)).to_bytes(2,'little')*3

def entropy_dict(v, seed=SEED, dict_id=9, reps=(2,8,4)):
    assert 5<=v<=7
    body = (0xec30a430+v).to_bytes(4,'little')
    if v==7:
        body += dict_id.to_bytes(4,'little')
    body += WEIGHTS+TABLES
    if v==7:
        body += b"".join(d.to_bytes(4,'little') for d in reps)
    return body+PREFIX+seed

def huffman(v,repeat=False,single=False):
    assert not repeat or single
    if single:
        assert v>=5
        bits=(b"" if repeat else WEIGHTS)+b"\x55"*8+b"\x01"
    else:
        lanes=(b"\x55\x55\x01",b"\xaa\xaa\x01")*2
        bits=WEIGHTS+b"\x03\0"*3+b"".join(lanes)
    n=64
    if v==1:
        head=block(0,n.to_bytes(2,'big')+bits)
    elif v<=4:
        head=((len(bits)<<21)+(n<<2)).to_bytes(5,'little')+bits
    else:
        head=((repeat<<22)+(single<<20)+(n<<10)+len(bits)).to_bytes(3,'big')+bits
    return block(0,head+(bytes.fromhex("0000a80000000001") if v<=4 else b"\0"))

def long_huffman(n):
    # At Q=2 and D=n>>8, v07's cost comparison selects X2 at D=30
    # and X4 at D=31. Only X4's table can feed this repeat reader.
    assert n in (7680,7936)
    lane=b"\x55"*(n//32)+b"\x01"
    bits=WEIGHTS+len(lane).to_bytes(2,'little')*3+lane*4
    header=((2<<28)+(n<<14)+len(bits)).to_bytes(4,'big')
    return block(0,header+bits+b"\0")

def entropy_sequence(v,reuse=False):
    # One dynamic or static-table sequence. Three 5-bit initial states,
    # followed by three 1-bit transitions. All select symbol zero.
    assert not reuse or v>=5
    descriptor=0 if v<=4 else 0xa8 if reuse else 0xfc
    head=(b"\x01\0" if v<=4 else b"\x01")+bytes([descriptor])+(b"\0" if v<=5 else b"")
    tail=b"\0\0\x04"
    return block(0,literals(v,OTHER)+head+(b'' if reuse else TABLES)+tail)

def varint(n):
    return bytes([128|(n&127)])+varint(n>>7) if n>=128 else bytes([n])

def fixtures():
    for v in range(1,8):
        def record(name, src, cap, dic=b''):
            return (v,name,(varint(cap)+src).hex(),dic.hex() or '-',cap)
        raw=frame(v,block(1,SEED))
        coded=frame(v,compressed(v))
        match=compressed(v,b'',ll=0)
        repeat=compressed(v,b'',ll=0,dist=None)
        repeated=frame(v,block(1,SEED),repeat)
        yield record("raw",raw,8)
        yield record("raw-short",raw,7)
        yield record("raw-dict",raw,8,PREFIX+OTHER)
        yield record("compressed",coded,24)
        yield record("compressed-short",coded,23)
        yield record("compressed-spare",coded,128)
        yield record("compressed-dict",coded,24,PREFIX+OTHER)
        yield record("compressed-twice",frame(v,compressed(v,SEED+OTHER,n=2)),48)
        yield record("compressed-tail",frame(v,compressed(v,SEED+OTHER)),32)
        yield record("distance-3",frame(v,compressed(v,dist=3)),24)
        yield record("block-rle",frame(v,block(2,b'!',16)),16)
        yield record("literal-rle",frame(v,compressed(v,b'!'*16,0,n=0,rle=True)),16)
        yield record("literal-raw",frame(v,compressed(v,SEED,0,n=0)),8)
        yield record("same-frame",frame(v,block(1,SEED),match),24)
        yield record("same-frame-dict",frame(v,block(1,SEED),match),24,PREFIX+OTHER)
        yield record("repeat-initial",repeated,24)
        yield record("repeat-after-match",frame(v,compressed(v),repeat),40)
        yield record("separate-frames",raw+frame(v,match),24)
        yield record("separate-frames-dict",raw+frame(v,match),24,PREFIX+OTHER)
        yield record("external",frame(v,match),16,PREFIX+SEED)
        yield record("external-alt",frame(v,match),16,PREFIX+OTHER)
        yield record("external-none",frame(v,match),16)
        yield record("two-frames",raw+coded,32)
        yield record("two-frames-short",raw+coded,31)
        yield record("mixed",MODERN+coded+SKIP+raw+MODERN,38)
        yield record("mixed-short",MODERN+coded+SKIP+raw+MODERN,37)
        yield record("partial-frame",coded[:-1],24)
        yield record("trailing",coded+b'!',24)
        yield record("bad-following",coded+b'WRONG!',24)
        yield record("modern-first-bad-following",MODERN+coded+b'WRONG!',27)
        yield record("empty",frame(v),0)
        if v in (4,5):
            yield record('reserved',frame(v,block(1,SEED),header=b'\x10'),8)
        if v>=5:
            yield record("repeat-literals",frame(v,compressed(v,dist=None)),24)
            for k in (5,6,7):
                dic=(0xec30a430+k).to_bytes(4,'little')+b'\x00'*12+SEED
                yield record('dict-magic-'+str(k),frame(v,match),16,dic)
        if v>=6:
            yield record('reserved',frame(v,block(1,SEED),header=b'\x20' if v==6 else b'\x08\0'),8)
            for k in (0,23,24,25):
                hdr=bytes([0x40 if v==6 else 0x20,k])
                yield record('size-'+str(k),frame(v,compressed(v),header=hdr),24)
            yield record("prior-tables",frame(v,compressed(v),compressed(v,OTHER,reuse=True)),48)
            yield record("missing-tables",frame(v,compressed(v,OTHER,reuse=True)),24)
        if v==7:
            yield record("id-absent",frame(v,block(1,SEED),header=b"\x01\0\x09"),8)
            yield record("id-raw",frame(v,block(1,SEED),header=b"\x01\0\x09"),8,PREFIX+SEED)
            for name,end in [('zero',END),('other',b"\xff\xff\xff")]:
                yield record("checksum-"+name,frame(v,compressed(v),header=b"\x04\0",end=end),24)
        yield record("huffman-4",frame(v,huffman(v)),64)
        yield record("dynamic-fse",frame(v,block(1,SEED),entropy_sequence(v)),20 if v<=5 else 19)
        if v>=5:
            training=entropy_dict(v)
            static=entropy_sequence(v,True)
            yield record("dict-table-use",frame(v,static),12 if v==5 else 11,training)
            yield record("dict-table-none",frame(v,static),12 if v==5 else 11)
            yield record("dict-trained",frame(v,match),16,training)
            yield record("dict-trained-alt",frame(v,match),16,entropy_dict(v,OTHER))
            yield record("dict-rep",frame(v,repeat),16,training)
            yield record("raw-rep",frame(v,repeat),16,PREFIX+SEED)
            single=huffman(v,single=True)
            again=huffman(v,True,True)
            yield record("huffman-1",frame(v,single),64)
            yield record("huffman-dict",frame(v,again),64,training)
            yield record("huffman-reuse",frame(v,single,again),128)
            yield record("huffman-missing",frame(v,again),64)
            yield record("repeat-later",frame(v,compressed(v),compressed(v,OTHER,dist=None)),48)
            yield record("repeat-later-reset",coded+frame(v,compressed(v,OTHER,dist=None)),48)
            yield record("repeat-later-dict",frame(v,compressed(v,OTHER,dist=None)),24,training)
        if v>=6:
            reuse=compressed(v,b'',ll=0,n=6,reuse=True)
            yield record("prior-tables-long",frame(v,block(1,SEED),match,reuse),120)
            yield record("missing-tables-long",frame(v,block(1,SEED),reuse),104)
            yield record("reset-tables-long",frame(v,block(1,SEED),match)+frame(v,block(1,SEED),reuse),128)
        if v==7:
            yield record("id-correct",frame(v,match,header=b"\x01\0\x09"),16,training)
            yield record("id-mismatch",frame(v,match,header=b"\x01\0\x09"),16,entropy_dict(v,dict_id=10))
            for n in (7680,7936):
                yield record('long-huffman-'+str(n),frame(v,long_huffman(n),again),n+64)
            yield record("dict-rep-zero",frame(v,match),16,entropy_dict(v,reps=(0,8,4)))
    yield 7,"all-generations",(varint(168)+b"".join(frame(v,compressed(v)) for v in range(1,8))).hex(),"-",168

if __name__=='__main__':
    for fields in fixtures():
        print(*fields)
