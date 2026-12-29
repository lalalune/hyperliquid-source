"""Follow the #115 order caller to placed allocator dependencies, offline."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack
from subprocess import check_output
import json
import re
import sys
import capstone as cs

def digest(x):
    return sha256(x).hexdigest()

elf=Path('artifacts/node/115/hl-node').read_bytes()
assert digest(elf)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-006 #115',digest(elf),cs.__version__,sys.version)
fde={int(a,16):int(b,16) for a,b in re.findall(r'pc=(\w+)\.\.(\w+)',Path('work/ob-fde').read_text(encoding="utf-8"))}
got={int(f[0],16):int(f[3],16) for line in Path('work/ob-got').read_text(encoding="utf-8").splitlines()
     if (f:=line.split())[2]=='R_X86_64_RELATIVE'}
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
code={}
for start in (0x59316a0,0x5962af0,0x5963650,0x141e264):
    a=start
    for ins in md.disasm(elf[a-4096:fde[a]-4096],a):
        assert a==ins.address
        code[a]=ins
        if sys.argv[2]=='debug' and (start!=0x59316a0 or
              any(lo<=a<hi for lo,hi in [(0x5931791,0x59317d8),(0x59318bc,0x593192c),
              (0x5931993,0x5931a28),(0x5931acd,0x5931b38),(0x5931bdb,0x5931c55),
              (0x593228d,0x59322d3)])):
            print(hex(a),ins.bytes.hex(),ins.mnemonic,ins.op_str)
        a+=ins.size
    assert a==fde[start]

def imm(a):
    op=code[a].operands[-1]
    assert op.type==cs.CS_OP_IMM
    return op.imm

def call(a):
    i=code[a]
    assert i.mnemonic=='call'
    return got[a+i.size+i.operands[0].mem.disp]

destinations={0x5931919:0x5962af0,0x5962b4e:0x141e264,0x59636cb:0x635a7a0,0x5963701:0x6355830}
for a in [0x59319a5,0x59319e2,0x5931bf1,0x5931c19,0x59322ac,0x59322cd]:
    destinations[a]=0x635de30
assert all(call(a)==v for a,v in destinations.items())
assert imm(0x5962b25)==0x5963650
destinations[0x5962b25]=0x5963650
assert imm(0x593190b)==0x59317e0 and imm(0x59318cb)==0x5931b38
assert imm(0x5962b16)==8 and imm(0x5962b1c)==72
assert imm(0x5962b05)==4 and imm(0x5962b01)==5
assert imm(0x5931be8)==56 and imm(0x5931c38)==5
registry=Path('research/byte-windows.json').read_bytes()
bodies=[]
for addr in sorted(set(destinations.values())):
    pos=registry.index(b'"start":'+str(addr).encode()+b',')
    start=registry.rindex(b'{"id":',0,pos)
    w=json.JSONDecoder().raw_decode(registry[start:start+8192].decode())[0]
    assert w['start']==addr and w['end']==fde[addr]
    target=elf[addr-4096:fde[addr]-4096]
    s=w['source']
    with open(s['path'],'rb') as f:
        f.seek(s['offset'])
        src=f.read(s['length'])
    assert src==target and digest(src)==s['body_sha256']==w['target_body_sha256']
    assert src[:-1]+bytes([src[-1]^1])!=target
    bodies.append(dict(address=hex(addr),size=len(src),label=w['label'],id=w['id'],
         dependency=w.get('dependency','rust-alloc (inferred from symbol)'),source=s,
         raw_equal=True,edges=[hex(a) for a,v in destinations.items() if v==addr]))
probe=Path('work/obgrow.bin').read_bytes()
assert len(probe)!=100
record=dict(target_sha256=digest(elf),existing_windows=bodies,
            standalone_probe=dict(address='0x5962af0',target_size=100,source_size=len(probe),
            source_sha256=digest(probe),compiler_hex=probe.hex(),offset=0,raw_equal=False,
            dependency='rust-alloc',label='standalone Vec<[u64;9]>::push grow_one'))
Path('work/ob-storage.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
print('existing dependencies',len(bodies),sum(w['size'] for w in bodies),'raw equal bytes, six byte mutations detected')
print('standalone probe',len(probe),'vs 100, extent mismatch')

def project(n,route,aux,fail,mutation=''):
    count=n+(route==1)+2*(route==2)
    calls=[]
    def result(status,capacity=0,pointer=0,length=0):
        return pack('<HQQQB',status,capacity,pointer,length,len(calls))+b''.join(calls)
    cap=0
    ptr=8
    for i in range(0 if route==4 else n+int(mutation=='early' and route in [1,2])):
        if i==cap:
            cap=max(imm(0x5962b05),cap*2)
            size=cap*imm(0x5962b1c)
            calls.append(pack('<QQQ',1 if i==0 else 2,0 if i==0 else ptr,size))
            if len(calls)==fail:
                return result(0xaaaa,size)
            ptr=len(calls)*65536
    if count:
        calls.append(pack('<QQQ',3,4096,(count+2)*imm(0x5931be8)))
    if route==4:
        status=0xb7
    elif route==1:
        status=0x69
    elif not n:
        status=imm(0x5931c4c)
    elif route==3:
        status=imm(0x5932327)
    else:
        return result(imm(0x5931b24),cap,ptr,n)
    if cap:
        calls.append(pack('<QQQ',3,ptr,(n if mutation=='length' else cap)*72))
    if 0<aux<2**63 and mutation!='leak':
        calls.append(pack('<QQQ',3,8192,aux<<imm(0x5931c38)))
    return result(status)

actual=check_output([sys.argv[1]])
offset=0
controls=Counter()
counts=Counter()
for case in product(range(34),range(5),[0,2**63,7],range(6)):
    expected=project(*case)
    part=actual[offset:offset+len(expected)]
    assert part==expected,(case,part.hex(),expected.hex())
    counts[part[:2].hex()]+=1
    offset+=len(part)
    for m in ('early','length','leak'):
        controls[m]+=part!=project(*case,mutation=m)
assert offset==len(actual) and min(controls.values())>0
print(sys.argv[2],sum(counts.values()),dict(counts),len(actual),digest(actual),dict(controls))
