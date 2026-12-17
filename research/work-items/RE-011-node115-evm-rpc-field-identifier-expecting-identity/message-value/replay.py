"""Static message conversion predicates and diagnostic edges."""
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
for f in (src/"message.rs",packet/"probe.rs"):
    print(f.name,sha(f.read_bytes()))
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

owner=decode(0x16fe920,0x16ff3b2)
for a in (0x16fe9f1,0x16fec77):
    assert owner[a].mnemonic=='call' and owner[a].operands[0].imm==0x16fe790
    for pc,i in owner.items():
        if a-13<=pc<a+24:
            show(i)
ins=decode(0x16fe790,0x16fe91b)
for i in ins.values():
    show(i)

def rip(pc):
    i=ins[pc]
    return pc+i.size+i.disp

table=rip(0x16fe7ad)
assert table==0x47dee4
targets=[table+x for x in struct.unpack_from('<4i',b,table)]
print(hex(table),b[table:table+16].hex(),*[hex(x) for x in targets])
assert targets==[0x16fe7bd,0x16fe873,0x16fe7e7,0x16fe81c]
assert ins[0x16fe7a1].bytes.hex()=='83c0f4' and ins[0x16fe7a4].op_str=='eax, 3'
assert ins[0x16fe7a7].op_str=='0x16fe8f1'
assert rip(0x16fe7fa)==rip(0x16fe82f)==0x64dfca8
assert rip(0x16fe8d8)==0x640bb50 and rip(0x16fe8f1)==0x640bcb0
assert ins[0x16fe8d3].operands[1].imm==6
assert ins[0x16fe903].operands[0].imm==0x1704de0
rel=check_output(['readelf','-rW',target],text=True).splitlines()
for a,dest in [(0x640bb68,0x16f0fd0),(0x640bcc8,0x16f0fd0),(0x64dfca8,0x16815e0),
               (0x64df480,0x6355830),(0x64e0910,0x5c54c30)]:
    row,=(r for r in rel if r.startswith(f'{a:016x} '))
    assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1],16)==dest
    print(row)
    print(next(r for r in frames if f'pc={dest:016x}..' in r))
print(next(r for r in rel if r.startswith('00000000064df508 ') and 'memcpy@' in r))
# The validator's lead widths and the four exceptional second-byte cases.
width=b[0x46ebe7:0x46ece7]
print('width',width.hex())
def valid(x):
    while x:
        n=width[x[0]]
        if not n or len(x)<n or any(c & 192 != 128 for c in x[1:n]):
            return False
        lo,hi={224:(160,191),237:(128,159),240:(144,191),244:(128,143)}.get(x[0],(128,191))
        if n>=3 and not lo<=x[1]<=hi:
            return False
        x=x[n:]
    return True

inputs=bytearray()
oracle=bytearray()
count=bad=0
def case(tag,x):
    global count,bad
    count+=1
    inputs.extend(bytes([tag,len(x)])+x)
    path=targets[tag-12] if 12<=tag<=15 else None
    if path is None:
        oracle.append(255)
        return
    invalid=path in (0x16fe7e7,0x16fe81c) and not valid(x)
    bad+=invalid
    oracle.append(6 if invalid else 0)
    oracle.extend(x)

for tag in range(256):
    case(tag,b"")
    case(tag,"𐀀λ\0".encode())
for lead in range(256):
    for second in range(256):
        n=width[lead]
        x=bytes([lead,second])+b'\x80'*max(0,n-2)
        for tag in (14,15):
            case(tag,x)
for x in (b'\xc2',b'\xed\x80',b'\xf4\x80\x80',b'a'*32+b'\xe0\xa0\xff',b'\xf1\x80\x80\x7f'):
    for tag in (14,15):
        case(tag,x)
print('cases',count,'invalid bytes',bad,'input',sha(inputs),'expected',sha(oracle))
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=inputs)
        assert got==oracle
        altered=inputs.copy()
        altered[0]=12
        assert check_output([exe],input=altered)!=oracle
        print(level,sha(got),'changed tag rejected')
