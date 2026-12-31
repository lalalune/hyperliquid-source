"""Static error body predicates and diagnostic edges."""
import hashlib
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import capstone

assert __debug__
packet = Path(__file__).resolve().parent
src = Path("src/node115-evm-rpc-field-identifier-expecting")
target = Path("artifacts/node/115/hl-node")
sha = lambda x: hashlib.sha256(x).hexdigest()
b = target.read_bytes()
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115",sha(b),"Capstone",capstone.__version__)
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"tests/error_body.rs",packet/"probe.rs"):
    print(f.relative_to(src) if f.is_relative_to(src) else f.name,sha(f.read_bytes()))
for tool in ("rustc","readelf"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
for row in check_output(["readelf","-SW",target],text=True).splitlines():
    if " .text " in row or " .rodata " in row:
        print(row)
        f = row.split()
        assert int(f[3],16)-int(f[4],16)==(4096 if ".text" in row else 0)
frames = check_output(["readelf","-wf",target],text=True).splitlines()
import struct
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True

def decode(start,end):
    row,=(r for r in frames if f'pc={start:016x}..{end:016x}' in r)
    raw=b[start-4096:end-4096]
    print(row,sha(raw))
    ins={i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in ins.values())==len(raw)
    return ins

def show(i):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())

parent=decode(0x16fdf90,0x16fe4d2)
assert parent[0x16fe0cf].mnemonic=="call" and parent[0x16fe0cf].operands[0].imm==0x16fe920
for pc,i in parent.items():
    if 0x16fe0b9<=pc<=0x16fe0e4:
        show(i)
owner=decode(0x16fe920,0x16ff3b2)
from itertools import product
for i in owner.values():
    show(i)

def imm(pc):
    return owner[pc].operands[-1].imm

def literal(pc,n):
    i=owner[pc]
    ptr=pc+i.size+i.disp
    print(hex(pc),hex(ptr),b[ptr:ptr+n].hex())
    return b[ptr:ptr+n]

assert [literal(pc,n) for pc,n in [(0x16ff1b4,4),(0x16ff20b,7),(0x16ff262,4)]]==[b'code',b'message',b'data']
assert literal(0x16feda0,4)==b'code' and literal(0x16fed50,7)==b'message'
for addr,sites in {
    0x1705900:[0x16fe9b7,0x16fec0f],
    0x16fe790:[0x16fe9f1,0x16fec77],
    0x16fd260:[0x16fecff,0x16fed13,0x16fee4e,0x16fefcd],
    0x173d830:[0x16fefba,0x16ff14a,0x16ff2f8],
    0x17048c0:[0x16ff30f],
}.items():
    print(next(r for r in frames if f'pc={addr:016x}..' in r))
    assert all(owner[a].mnemonic=='call' and imm(a)==addr for a in sites)

seq,mp=imm(0x16fe937),imm(0x16fe94b)
assert (seq,mp)==(20,21)
assert imm(0x16fe9d5)==1 and imm(0x16fedf3)==2
limit=imm(0x16ff05b)
assert limit==3 and imm(0x16ff11c)==0x16ff2d7
assert [imm(pc) for pc in (0x16fec01,0x16fec66,0x16fecce)]==[0x16ff1a7,0x16ff1fe,0x16ff255]
assert imm(0x16fed45)==0x16feda0 and imm(0x16fed4a)==0x16fee0c
# Recover data treatment from the comparison immediates and taken destinations.
routes={}
for shape,sites,skip,inner in [
    (seq,[0x16fee2e,0x16fee37,0x16fee40],0x16ff017,0x16fefc4),
    (mp,[0x16fecdd,0x16fece6,0x16feceb],0x16fea66,0x16fed06)]:
    routes[shape]={}
    for pc in sites:
        branch=pc+owner[pc].size
        assert owner[branch].mnemonic=='je'
        dest=imm(branch)
        routes[shape][imm(pc)]={skip:'absent',inner:'inner'}[dest]
    assert owner[inner].disp==(0x48 if shape==seq else 8)
print('routes',routes)
base=0x47df30
guards=[base+i for i in struct.unpack_from('<3i',b,base)]
print(hex(base),b[base:base+12].hex(),*[hex(a) for a in guards])
assert guards==[0x16febfc,0x16fec63,0x16fecc7]

def outcome(shape,items,mutate=False):
    seen=set()
    call=0
    if shape not in (seq,mp):
        return 100,0
    for pos,item in enumerate(items):
        idx=item>>5 if shape==mp else pos
        if shape==seq and pos==limit:
            return 110+len(items),call
        if idx==4:
            return 101,call
        if idx>=len(guards):
            continue
        guard=guards[idx]
        if guard in seen:
            return 130+idx,call
        seen.add(guard)
        v=item&31
        if guard==0x16febfc and v!=0:
            return 102,call
        if guard==0x16fec63 and v!=2:
            return 103,call
        if guard==0x16fecc7:
            route=routes[shape].get(v,'direct')
            if route=='absent' and not mutate:
                continue
            call=42 if route=='inner' else 99 if v in (0,1,2,3,16,18) else v
            if call==31:
                return 104,call
    for idx in range(2):
        if guards[idx] not in seen:
            return (110+len(items) if shape==seq else 120+idx),call
    return call,call

stream=bytearray()
expected=bytearray()
diff=0
def case(shape,items):
    global diff
    stream.extend([shape,len(items),*items])
    ans=outcome(shape,items)
    expected.extend(ans)
    diff+=ans!=outcome(shape,items,True)

for shape in range(256):
    case(shape,[])
for n in range(1,6):
    for items in product([0,1,34,35,80,81,82,83,95,127,128],repeat=n):
        case(mp,items)
for n in range(1,5):
    for items in product([0,1,2,3,16,17,18,19,31],repeat=n):
        case(seq,items)
for tag in range(32):
    case(seq,[0,2,tag,31,31])
    case(mp,[0,34,64+tag])
print('cases',len(expected)//2,'inputs',sha(stream),'expected',sha(expected),'absent mutation differences',diff)
assert diff>0
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        assert got==expected
        print(level,sha(got),'matched')
import json
print(json.dumps(dict(target=sha(b),address="0x16fe920",size=0x16ff3b2-0x16fe920,
                      source_sha256=sha((src/"error_body.rs").read_bytes()),raw_comparison=None,
                      cases_per_build=len(expected)//2,builds=2,disagreements=0,mutation_differences=diff), sort_keys=True))
