"""Offline file comparison, target evidence, transfer and release controls."""
from disconnect import (x,Stream,ROOT,HERE,STATE,END,HELLO,BEGIN,FRAMES,
                        require,timestamp,datetime,U64,RELEASE)
from byte_progress import digest
import argparse
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import tempfile

VERIFY=b'peer verification failed: Timed out connecting to peer'

def inputs():
    counts=[0,1,2,9,10,99,100,999,1000,9999,10000,99999999,10**8,
            2**32-1,2**32,2**63-1,2**63,10**19,U64-1,U64]
    messages=[b'',b'broken pipe',VERIFY,b'\r\n"\\\t\b\f/\x7f',bytes(range(32)),
              'RPC Δ / 日本語'.encode(),b'x'*29,b'x'*128,b'x'*511]
    for i in range(368):
        flags=i%4 + (16 if i//4%2 else 0)
        ip=bytes([0,1,9,10,99,100,254,255][(i+j)%8] for j in (0,3,4,6))
        start=timestamp(datetime(2024,2,28+i%2,i%24,15,i%60),[0,1,1000,1000000,123456789][i%5])
        now=timestamp(datetime(2024,2,29,14,i//60,i%60),[0,999999999,1000000,999000][i%4])
        if i<8:
            yield ip,flags|4,start,now,0,b''
        elif i<16:
            yield ip,flags|8,start,now,2,VERIFY
        else:
            yield ip,flags,start,now,counts[(i-16)%len(counts)],messages[(i-16)%len(messages)]


def suite(m):
    cases=[]
    expected=[]
    for row in inputs():
        ip,flags,start,now,n,reason=row
        a,b=[m.line_for(site,*row) for site in (0,1)]
        require(a==b,'listener agreement')
        expected.append(a)
        cases.append(f'{ipaddress.IPv4Address(ip)}\t{flags}\t{start[0]}\t{now[0]}\t{n}\t{reason.hex()}\n')
    content=b''.join(expected)
    return ''.join(cases).encode(),content,dict(cases=len(cases),lines=content.count(b'\n'),bytes=len(content))

def trial(build,t,b):
    exe=build/'target/release/verify-peer'
    with tempfile.TemporaryDirectory() as root:
        observed=subprocess.check_output([exe,root],input=t,timeout=90)
    if observed!=b:
        i=next((i for i,(u,v) in enumerate(zip(b,observed)) if u!=v),min(len(observed),len(b)))
        raise ValueError((i,b[i:i+120],observed[i:i+120]))
    return digest(exe.read_bytes())


def controls(im):
    # Selected immediate fields and displacement bytes. Alter just one
    # in the evaluator's private view, after authenticating the input.
    changes=[
        (0x2acd823,0x06,0x07),(0x2ad171d,0x06,0x07),
        (0x2acd839,16,15),(0x2ad1733,16,15),
        (0x2ad0655,19,18),(0x2ad4665,19,18),
        (0x2ad0623,0x50,0x68),(0x2ad4633,0x50,0x68),
        (0x2ad062a,0x6c,0x70),(0x2ad463a,0x6c,0x70),
        (0x2ad06b8,0x74,0x75),(0x2ad46c5,0x74,0x75),
        (0x25f41b7,0x5b,0x7b),(0x25f4203,44,32),
        (0x25f4293,44,32),(0x25f4335,56,48),(0x25f43cd,68,64),
        (0x25f4491,93,125),(0x25f44e6,10,13),
        (0x25f6f22,91,123),(0x25f7086,36,32),
        (0x25f70c9,5,4),(0x25f710f,93,125),
        (0x25bf3d9,0x75,0x76),(0x25bf448,92,47),(0x26a7209,2,1),
        (0x25fba41,20,19),
    ]
    harness=Stream(im)
    sample=list(inputs())[19]
    for site in (0,1):
        harness.line_for(site,*sample)
    results=[]
    for pc,old,new in changes:
        require(pc in harness.cache,f'missing site {pc:x}')
        op=harness.cache[pc]
        code=harness.read_code(pc,op.size)
        require(old in code,f'control {pc:x} {code.hex()}')
        offset=code.rindex(old)
        mutant=Stream(im,{pc+offset:new})
        site=int(0x2ad1000<=pc<0x2ad5000)
        for i in (19,20,26,35,16,17,21,30,31,32,33,34,15):
            sample=list(inputs())[i]
            expected=harness.line_for(site,*sample)
            try:
                observed=mutant.line_for(site,*sample)
            except (ValueError,x.Halt,x.EvidenceError,OverflowError) as e:
                reason=str(e)
            else:
                if observed==expected:
                    continue
                reason='output'
            results.append(dict(pc=hex(pc),code=code.hex(),offset=offset,new=new,
                                case=i,listener=site,reason=reason))
            break
        else:
            raise ValueError(f"unchanged {pc:x}")
    return results


def evidence(m,build):
    from elf_index import sections
    raw=m.raw
    edges={0x2acd866:0x2d4d0b0,0x2ad1760:0x2d4d0b0,0x2ad0683:0x2d4e730,0x2ad4690:0x2d4e730,
           0x2d4d215:0x25f6ee0,0x2d4e8bb:0x25f4170,0x25f7196:0x14c37f0,0x25f44fe:0x14c37f0,
           0x25f7011:0x26a71c0,0x25f42a8:0x26a71c0,0x25f436b:0x25fba40,0x25f43e5:0x2506050}
    slots={0x2ad06c2:0x64e7290,0x2ad46cf:0x64e7290,0x2acf3d9:0x64e0990,0x2ad33a6:0x64e0990,
           0x2d4d0d4:0x64e0990,0x2d4e74a:0x64e0990,0x2ad05a4:0x64df6e8,0x2ad45bd:0x64df6e8}
    for prefix,table in [(b'\xe8',edges),(b'\xff\x15',slots)]:
        for pc,dest in table.items():
            op=raw(pc,len(prefix)+4)
            require(op.startswith(prefix) and pc+len(op)+int.from_bytes(op[-4:],'little',signed=True)==dest,'edge')
    strings={0x454700:b'got tcp greeting',0x6056de:b'dropping connection',
             0x44900c:b'\x1apeer verification failed: \xc0\0',0x5f3ede:b'Ip',
             0x5f144d:b'false',0x459fd8:b'true'}
    for pc,s in strings.items():
        require(raw(pc,len(s))==s,'string')
    rel=m.image.relative()
    require(rel[0x64e7290]==RELEASE and rel[0x64e0990]==0x1629690,'release & UTC')
    got={hex(slot):hex(rel[slot]) for slot in set(slots.values())|
         {0x64e13d8,0x64e13e0,0x64e6e88,0x64e7278,0x64df480,0x64df4a0,0x64e0f80,0x64df6f0}}
    bodies={}
    for pc in sorted(FRAMES|{0x2accee0,0x2ad0db0,0x26a1370,0x4fac470,0x14c37f0,RELEASE}):
        _,end=m.image.exact_fde(pc)
        bodies[hex(pc)]=dict(end=hex(end),offset=m.image.offset(pc),size=end-pc,
                             sha256=digest(raw(pc,end-pc)),visited=sum(pc<=i<end for i in m.seen))
    ranges=HELLO+BEGIN+END+[(0x2acd7b5,0x2acd7d7),(0x2ad16b4,0x2ad16d6),(0x2ad1774,0x2ad17e0),
        (0x2acd87a,0x2acd8c6),(0x2ad0475,0x2ad05cf),(0x2ad449d,0x2ad45df),(0x26a1377,0x26a1389)]
    exe=build/'target/release/verify-peer'
    binary=exe.read_bytes()
    names=subprocess.check_output(['nm','-S','-C',exe],text=True).splitlines()
    symbol,=[s for s in names if s.endswith(' serde_json::ser::format_escaped_str_contents')]
    addr,length=[int(v,16) for v in symbol.split()[:2]]
    text,=[row for row in sections(binary) if row['name']=='.text']
    pos=addr-text['address']+text['offset']
    start,end=m.image.exact_fde(0x25bf330)
    require(length!=end-start,'serializer candidate changed')
    return dict(calls={hex(k):hex(v) for k,v in {**edges,**slots}.items()},slots=got,
                fdes=bodies,raw={hex(a):raw(a,b-a).hex() for a,b in ranges},
                strings={hex(a):b.hex() for a,b in strings.items()},
                escape=raw(rel[0x64e13d8],256).hex(),digits=raw(rel[0x64e13e0],16).hex(),
                comparison=dict(symbol=symbol,file_offset=pos,target=raw(start,end-start).hex(),
                                rebuilt=binary[pos:pos+length].hex(),equal=False))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('builds',nargs=2,type=Path)
    parser.add_argument('--record',action='store_true')
    args=parser.parse_args()
    first,second=[path.resolve() for path in args.builds]
    require(first!=second,'distinct builds')
    im=x.load_image()
    m=Stream(im)
    t,b,summary=suite(m)
    result=trial(first,t,b)
    require(result==trial(second,t,b),'independent builds')
    records=evidence(m,first)
    records['controls']=controls(im)
    require(len(records['controls'])==27,'mutation count')
    summary.update(target=x.SHA256,driver=result,inputs=digest(t),outputs=digest(b),
                   sites=len(m.seen),steps=m.steps,controls=len(records['controls']))
    records['summary']=summary
    for path,body in [('cases.tsv',t),('lines.jsonl',b),
                      ('records.json',(json.dumps(records,indent=2,sort_keys=True)+'\n').encode())]:
        if args.record:
            (HERE/path).write_bytes(body)
        else:
            require((HERE/path).read_bytes()==body,'stale '+path)
    print(json.dumps(summary,sort_keys=True))

if __name__=='__main__':
    main()

