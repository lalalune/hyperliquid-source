"""Buffered map first and later dispatch."""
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
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"data.rs",src/"data_map.rs",src/"tests/data_map.rs",packet/"probe.rs"):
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

import json
from itertools import product
start,end=0x16b5100,0x16b56e3
all_ins={}
for lo,hi in [(start,end),(0x16fe4e0,0x16fe689),(0x16fe690,0x16fe785),
              (0x16fccd0,0x16fce06),(0x172d810,0x172dfb5),(0x16fd260,0x16fd8a7)]:
    for pc,i in decode(lo,hi).items():
        all_ins[pc]=i
        if lo in (0x172d810,0x16fd260) and not (0x172db22<=pc<=0x172dbeb or 0x16fd39d<=pc<=0x16fd467):
            continue
        show(i)
def imm(pc): return all_ins[pc].operands[-1].imm
def ptr(pc):
    i=all_ins[pc]
    return pc+i.size+i.disp
for pc,callee in [(0x16fd3dc,start),(0x16b5153,0x16fe4e0),(0x16b51e2,0x16fe690),
                  (0x16b5205,0x1700d90),(0x16b52b9,0x16fd260),(0x16b5346,0x172d810),
                  (0x16b53d6,0x16fccd0),(0x16fcd17,0x16fe790),(0x16fcd5f,0x16fd260),
                  (0x16b546d,0x172d810),(0x16fd456,0x173d830),(0x16fd467,0x17044a0)]:
    assert all_ins[pc].mnemonic=='call' and imm(pc)==callee
for pc,targets in [(0x16fe4fd,[0x16fe50d,0x16fe5b6,0x16fe575,0x16fe57c]),
                   (0x16fe6ad,[0x16fe6bd,0x16fe706,0x16fe6ce,0x16fe6d4])]:
    addr=ptr(pc)
    print(hex(addr),b[addr:addr+16].hex())
    assert [addr+x for x in struct.unpack_from('<4i',b,addr)]==targets
n=imm(0x16fe515)
assert n==imm(0x16fe5be)==30
addr=ptr(0x16fe51f)
assert ptr(0x16fe536)==addr+n-16 and ptr(0x16fe5c4)==addr and ptr(0x16fe5db)==addr+n-16
marker=b[addr:addr+n]
print(hex(addr),marker.hex(),marker)
assert imm(0x16fe54f)==imm(0x16fe5f4)==0x16fe651
assert imm(0x16fd3e8)==0x16fd806 and imm(0x16fd42a)==0x16fd806
keys=[b'x',b'y',marker,marker,b'x',b'x',b'\xff',None,marker,b'']
for i in range(n):
    bad=bytearray(marker)
    bad[i]^=1
    keys.append(bytes(bad))

def oracle(items,mutate=False):
    fields={}
    for i,(k,v) in enumerate(items):
        key=keys[k]
        if not i:
            if 4<=k<=8: return bytes([0,1])
            if key==marker:
                if v not in (1,2,3): return bytes([0,4])
                if v==3: return bytes([1,5])
                if len(items)>1: return bytes([1,10+len(items)])
                return bytes([1,19+v])
        if key is None: return bytes([0,2])
        if key==b'\xff': return bytes([0,3])
        if v>=4: return bytes([0,v+2])
        if not mutate or key not in fields:
            fields[key]=v
    return bytes([0,30+len(fields)])+b''.join(bytes([len(k)])+k+bytes([v]) for k,v in fields.items())

stream=bytearray()
expected=bytearray()
changed=0
def case(items):
    global changed
    stream.extend(bytes([len(items)])+bytes(x for pair in items for x in pair).ljust(6,b'\0'))
    result=oracle(items)
    expected.extend(result)
    changed+=result!=oracle(items,True)
for count in range(4):
    for items in product(list(product(range(10),range(6))),repeat=count):
        case(items)
for key in range(10,len(keys)):
    for v in range(6): case([(key,v)])
assert changed
print('first-wins differences',changed,'input',sha(stream),'expected',sha(expected))
target_body=b[start-4096:end-4096]
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        assert got==expected
        sym,=(r for r in check_output(['nm','-SC',exe],text=True).splitlines() if r.endswith(' probe::visitor::object'))
        addr,size=[int(x,16) for x in sym.split()[:2]]
        sec,=(r.split() for r in check_output(['objdump','-h',exe],text=True).splitlines() if ' .text ' in r)
        off=addr-int(sec[3],16)+int(sec[5],16)
        code=exe.read_bytes()[off:off+size]
        assert len(code)==size
        print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label='probe::visitor::object',dependency='shared serialization inferred',source_sha256=sha((src/'data_map.rs').read_bytes()),opt=level,cases=len(stream)//7,actual=sha(got),raw_equal=target_body==code,compiler_size=size,compiler_sha256=sha(code),masks=[]), sort_keys=True))
