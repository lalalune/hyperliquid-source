"""Buffered data dispatch, scalar and recursive returns."""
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
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"data.rs",src/"tests/data.rs",packet/"probe.rs"):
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
caller=decode(0x16fe920,0x16ff3b2)
start,end=0x16fd260,0x16fd8a7
for pc in (0x16fecff,0x16fed13,0x16fee4e,0x16fefcd):
    show(caller[pc])
    assert caller[pc].operands[0].imm==start
owner=decode(start,end)
for i in owner.values(): show(i)
def imm(pc): return owner[pc].operands[-1].imm
assert imm(0x16fd5ba)==start and imm(0x16fd3dc)==0x16b5100
table=0x16fd27e+owner[0x16fd277].disp
raw=b[table:table+88]
print(hex(table),raw.hex())
routes=[table+x for x in struct.unpack('<22i',raw)]
assert routes==[0x16fd000+x for x in (0x35f,0x37b,0x34b,0x351,0x2d0,0x471,0x490,0x356,0x4d4,0x2f5,0x497,0x2aa,0x2d9,0x478,0x7bf,0x7cc,0x297,0x287,0x297,0x7c5,0x4f9,0x39d)]
limit=imm(0x16fd31a)
assert limit==imm(0x16fd4b8)==0x7fefffffffffffff
stream=bytearray()
expected=bytearray()
mutations=0
for tag,pc in enumerate(routes):
    op=owner[pc]
    vals=[0]
    if tag==0: vals=[0,1]
    if 1<=tag<=8:
        load=op
        mem=load.operands[1]
        w=mem.size
        assert mem.mem.disp==w
        signed=load.mnemonic.startswith('movs') or (w==8 and owner[pc+load.size].mnemonic=='mov')
        top=1<<(8*w)
        vals=range(top) if w<=2 else [0,1,top//2-1,top//2,top-1,2**31,2**32-1]
    if tag in (9,10):
        w=owner[pc+op.size].operands[1].size
        vals=[(j<<((8*w)-12))|m for j in range(4096) for m in (0,1,(1<<(8*w-12))-1)]
    if tag==11: vals=[0,127,128,2047,2048,0xd7ff,0xe000,65535,65536,0x10ffff]
    for n in vals:
        p=bytearray([tag]+[0xa5]*15)
        if tag==0:
            p[1]=n
            ans=bytes([1,n])
        elif tag<=8:
            p[w:2*w]=n.to_bytes(w,'little')
            x=int.from_bytes(p[w:2*w],'little',signed=signed)
            ans=bytes([2,int(x<0)])+(x%(1<<64)).to_bytes(8,'little')
            mutations+=int(x<0)
        elif tag<=10:
            p[w:2*w]=n.to_bytes(w,'little')
            widened=struct.pack('<d',struct.unpack('<f' if w==4 else '<d',p[w:2*w])[0])
            ans=b'\x02\x02'+widened if int.from_bytes(widened,'little')&imm(0x16fd30d)<=limit else bytes([0])
        elif tag<=13:
            p[4:8]=n.to_bytes(4,'little')
            data=(chr(n) if tag==11 else 'δ').encode()
            ans=bytes([3,len(data)])+data
        else:
            ans=bytes([{14:imm(0x16fd7d5),15:6,16:0,17:0,18:0,19:imm(0x16fd7c5),20:4,21:21}[tag]])
        for wrapper in range(3):
            stream.extend(p+bytes([wrapper]))
            expected.extend(bytes([16]) if wrapper==0 and tag in (16,18) else ans)
assert mutations>0
print('unsigned mutation changed direct cases',mutations, 'input',sha(stream),'expected',sha(expected))
target_body=b[start-4096:end-4096]
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        assert got==expected
        sym,=(r for r in check_output(['nm','-SC',exe],text=True).splitlines() if r.endswith(' probe::data::convert'))
        addr,size=[int(x,16) for x in sym.split()[:2]]
        sec,=(r.split() for r in check_output(['objdump','-h',exe],text=True).splitlines() if ' .text ' in r)
        off=addr-int(sec[3],16)+int(sec[5],16)
        code=exe.read_bytes()[off:off+size]
        assert len(code)==size
        print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label='probe::data::convert',dependency='shared serialization inferred',source_sha256=sha((src/'data.rs').read_bytes()),opt=level,cases=len(stream)//17,actual=sha(got),raw_equal=target_body==code,compiler_size=size,compiler_sha256=sha(code),masks=[]), sort_keys=True))
