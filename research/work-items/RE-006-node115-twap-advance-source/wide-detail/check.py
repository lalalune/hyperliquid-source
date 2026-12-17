"""FDE twins, external references and independent wide writer vectors."""
from pathlib import Path
import json, random, runpy, struct, subprocess, sys
from capstone.x86 import X86_REG_RIP, X86_OP_MEM

here = Path(__file__).resolve().parent
w = Path(sys.argv[1])
sys.argv[1] = str(w / 'rows')
old = runpy.run_path(str(here.parent / 'start-detail/check.py'))
c, get, digest = old['c'], old['get'], old['digest']
bits, minutes, scale = old['bits'], old['minutes'], old['scale']
a, b, size = 0x5182640, 0x2a81550, 1304
x, y = (get(i, size) for i in (a, b))
for addr in [a,b,0x3c087b0]:
    for i in c['decode'](addr, c['frames'][addr]-addr):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str.rstrip() or '-')
c['relative'](0x64e5a60,0x3c087b0)
assert get(0x5a10c62,5) == bytes.fromhex('e8d91977ff')
for addr, value in [(0x458cd0,struct.pack('<d',1e8)),(0x45a1d0,b'@'),(0x45a124,b'#'),
                    (0x433517,b'\xc0\xc0\0'),(0x7db4e1,b'PURR/USDC')]:
    print(hex(addr), value.hex())
    assert get(addr,len(value)) == value
for addr in [0x60d448,0x5ed748]:
    assert get(addr,2048) == old['table']
    print(hex(addr),digest(get(addr,2048)))

def compare(raw):
    left,right = [list(c['md'].disasm(buf,va)) for buf,va in [(raw,a),(y,b)]]
    assert len(left)==len(right)==275
    assert sum(i.size for i in left)==size==c['frames'][b]-b==c['frames'][a]-a
    refs=[]
    for i,j in zip(left,right):
        assert i.size==j.size
        if i.bytes==j.bytes:
            continue
        if i.mnemonic=='call' and i.bytes[0]==0xe8:
            k=i.imm_offset
            u,v=i.operands[0].imm,j.operands[0].imm
        else:
            assert all(any(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP for op in ins.operands) for ins in (i,j))
            k=i.disp_offset
            u,v=[ins.address+ins.size+ins.disp for ins in (i,j)]
        assert i.bytes[:k]==j.bytes[:k] and k+4==i.size
        assert u==v or (u==0x91b7c0 and v in (0x60d448,0x5ed748))
        refs.append([i.address-a+k,hex(u),hex(v)])
    assert len(refs)==38
    return refs

refs=compare(x)
for off in [r[0]+1 for r in refs]+[0x5182948-a+4,0x5182a56-a+2]:
    bad=bytearray(x)
    bad[off]^=1
    try:
        compare(bad)
    except AssertionError:
        print('rejected',hex(a+off))
    else:
        raise AssertionError(off)
rng=random.Random(3915)
rows=[]
for dec in range(256):
    for n in range(32):
        quote=255 if n%2 else dec
        total,price,filled,value=[rng.getrandbits(64) for _ in range(4)]
        if n%3==0:
            price=0
        duration=[59.9995,59.99949999,-2.,1e308,1e300,float('nan'),float('inf'),rng.random()*1e10][n%8]
        link=[0,42,2**64-1,2**64//10][n//8]
        l,r=[(0,0),(0,1),(1,0),(1,1)][n%4]
        pair=(n//4)%2
        name=['PURR/USDC','@1'][pair]
        if not l or not r:
            name='#'+str(min(2**64-1-100000000,10*link+l))
        rows.append(' '.join(map(str,[name,dec,quote,link,l,r,pair,total,price,bits(duration),filled,value,
            bits(total/scale[dec]),bits(price/scale[quote-dec]),minutes(duration),bits(filled/scale[dec]),bits(value/1e8)])))
payload=('\n'.join(rows)+'\n').encode()
subprocess.run([w/'wide'],input=payload,check=True)
print(json.dumps(dict(target_sha256=digest(c['data']),start=a,size=size,sha256=digest(x),peer=b,
    peer_sha256=digest(y),target_pair_equal_bytes=sum(i==j for i,j in zip(x,y)),references=refs,
    controls=40,cases=len(rows),vectors_sha256=digest(payload))))
