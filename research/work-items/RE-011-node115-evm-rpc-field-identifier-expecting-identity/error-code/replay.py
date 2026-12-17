"""Static numeric conversion predicates and diagnostic edges."""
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
for f in (src/"error_code.rs",packet/"probe.rs"):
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
for a in (0x16fe9b7,0x16fec0f):
    assert owner[a].mnemonic=='call' and owner[a].operands[0].imm==0x1705900
    for pc,i in owner.items():
        if a-9<=pc<a+15:
            show(i)
ins=decode(0x1705900,0x17059d4)
for i in ins.values():
    show(i)

def rip(pc):
    i=ins[pc]
    return pc+i.size+i.disp

assert rip(0x1705987)==rip(0x17059a6)==0x640bec0
assert rip(0x170599e)==0x64e0910
assert ins[0x17059bb].operands[0].imm==0x1704de0
rel=check_output(['readelf','-rW',target],text=True).splitlines()
for a,dest in [(0x640bed8,0x16f0f90),(0x64e0910,0x5c54c30)]:
    row,=(r for r in rel if r.startswith(f'{a:016x} '))
    assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1],16)==dest
    print(row)
    print(next(r for r in frames if f'pc={dest:016x}..' in r))

table=rip(0x1705913)
assert table==0x47e33c
targets=[table+x for x in struct.unpack_from('<8i',b,table)]
print(hex(table),b[table:table+32].hex(),*[hex(x) for x in targets])
assert ins[0x170590a].op_str=='eax, 7'
assert ins[0x170590d].op_str=='0x17059a6'
assert ins[0x1705934].mnemonic=='jns'
assert ins[0x1705942].mnemonic=='jbe'
assert ins[0x1705954].mnemonic=='movsxd' and ins[0x170595a].mnemonic=='jne'
assert ins[0x1705949].operands[1].imm==1 and ins[0x1705982].operands[1].imm==2

def expected(slot,swap=False,limit_delta=0):
    index=slot[0]-1
    if not 0<=index<len(targets):
        return 'Err(InvalidType)'
    if swap and index in (0,4):
        index ^= 4
    pc=targets[index]
    load=ins[pc]
    operand=load.operands[1]
    offset=operand.mem.disp
    raw=slot[offset:offset+operand.size]
    n=int.from_bytes(raw,'little',signed=load.mnemonic=='movsx')
    if pc==0x170592f and n>>31:
        return f'Err(Unsigned({n}))'
    if pc==0x1705938 and n>ins[0x170593c].operands[1].imm+limit_delta:
        return f'Err(Unsigned({n}))'
    low=int.from_bytes((n&0xffffffff).to_bytes(4,'little'),'little',signed=True)
    if pc==0x1705950 and low%(1<<64)!=n:
        return f'Err(Signed({int.from_bytes(raw,"little",signed=True)}))'
    return f'Ok({low})'

cases=[bytes([i])+bytes([0xa5])*15 for i in range(256)]
for tag in range(1,9):
    size=1<<((tag-1)%4)
    values=range(1<<(8*size)) if size<=2 else sorted({
        x%(1<<(8*size)) for x in (0,1,-1,-32768,-32603,2**31-1,2**31,
        2**31+1,-2**31,-2**31-1,2**32,2**63,2**63-1,2**64-1)})
    for n in values:
        buf=bytearray([0x5a]*16)
        buf[0]=tag
        buf[size:2*size]=n.to_bytes(size,'little')
        cases.append(bytes(buf))
        if size>=4:
            print(tag,hex(n),expected(buf))
inputs=b''.join(cases)
answers=[expected(slot) for slot in cases]
oracle=('\n'.join(answers)+'\n').encode()
print('cases',len(cases),'input',sha(inputs),'expected',sha(oracle))
for swap,delta in [(True,0),(False,-1)]:
    count=sum(expected(c,swap,delta)!=ans for c,ans in zip(cases,answers))
    assert count>0
    print('swap u8/i8',swap,'limit delta',delta,'mismatches',count)
for level in ('0','3'):
    with TemporaryDirectory(dir='work') as tmp:
        exe=Path(tmp)/'code'
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        actual=check_output([exe],input=inputs)
        assert actual==oracle
        print('opt',level,'matched',len(cases),sha(actual))
