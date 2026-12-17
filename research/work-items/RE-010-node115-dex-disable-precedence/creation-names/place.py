"""Compare only the Rust validator symbol, including its ELF relocations."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from, pack
from subprocess import check_output
import json, sys

def digest(b):
    return sha256(b).hexdigest()

def extract(lib):
    for member in check_output(['ar','t',lib],text=True).splitlines():
        if not member.endswith('.o'):
            continue
        obj=check_output(['ar','p',lib,member])
        assert obj[:6]==b'\x7fELF\x02\x01'
        start,=unpack_from('<Q',obj,40)
        n,names=unpack_from('<HH',obj,60)
        headers=[unpack_from('<IIQQQQIIQQ',obj,start+64*i) for i in range(n)]
        def section(i):
            pos,size=headers[i][4:6]
            return obj[pos:pos+size]
        def label(i):
            return section(names)[headers[i][0]:].split(b'\0')[0].decode()
        for j,h in enumerate(headers):
            if h[1]!=4 or '20check_dex_short_name' not in label(j):
                continue
            symtab=section(h[6])
            code=section(h[7])
            rel=section(j)
            entries=[]
            for i in range(0,len(rel),24):
                off,info,add=unpack_from('<QQq',rel,i)
                _,_,_,idx,val,size=unpack_from('<IBBHQQ',symtab,24*(info>>32))
                kind=info&0xffffffff
                assert add==-4 and code[off:off+4]==bytes(4)
                if kind==2:
                    literal=section(idx)[val:][:size or None].decode()
                    entries.append((off,'PC32',literal))
                else:
                    assert kind==4 and 'contains_fragment' in label(idx)
                    entries.append((off,'PLT32','contains_fragment'))
            yield code,entries

lib1,lib2,out=sys.argv[1:]
(raw,entries),=extract(lib1)
assert [(raw,entries)]==list(extract(lib2))
base=0x446ab10
node=Path('artifacts/node/115/hl-node').read_bytes()
target=node[base-4096:0x446ad57-4096]
assert len(raw)==len(target)==583 and len(entries)==28
# Symbol placements from the target xrefs. Check literal identity independently.
va=dict(nyse=0x45a1b4,cme=0x7d2388,hl=0x7d238b,hyp=0x7d238d,hkex=0x459f38,
        lse=0x7d2390,krx=0x7d2393,sgx=0x7d2396,cboe=0x45a15c,ice=0x7d2399,
        usd=0x7d16c8,eth=0x7d239c,btc=0x7d239f,sol=0x7d23a2,contains_fragment=0x43cd5b0)
assert set(x[2] for x in entries)==set(va)
for key,addr in va.items():
    if key!='contains_fragment':
        assert node[addr:addr+len(key)]==key.encode()
def link(bias=None):
    code=bytearray(raw)
    for off,kind,key in entries:
        code[off:off+4]=pack('<i',va[key]+(key==bias)-4-(base+off))
    return bytes(code)
linked=link()
def differences(code):
    return [i for i,(a,b) in enumerate(zip(code,target)) if a!=b]
print('raw differences',len(differences(raw)),'linked differences',differences(linked))
assert linked==target and len(differences(link('hl')))==1
assert len(differences(link('contains_fragment')))==14
src=Path('src/dex-registry/src/registry.rs')
result=dict(component='dex-registry',target_sha256=digest(node),source=str(src),
    source_sha256=digest(src.read_bytes()),label='check_dex_short_name',va=hex(base),
    size=len(raw),compiler_sha256=digest(raw),compiler_hex=raw.hex(),
    raw_mismatch_offsets=differences(raw),placed_mismatch_offsets=differences(linked),
    placed_sha256=digest(linked),placed_hex=linked.hex(),target_body_sha256=digest(target),
    helper_body_verified=False,dependency='contains_fragment at 0x43cd5b0 is an assumed placement',
    relocations=[dict(offset=o,kind=k,symbol=s,va=hex(va[s]),addend=-4) for o,k,s in entries])
Path(out).write_text(json.dumps(result,indent=2)+'\n')
