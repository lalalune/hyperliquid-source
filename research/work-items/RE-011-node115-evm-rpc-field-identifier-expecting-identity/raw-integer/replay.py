"""Static #115 integer path and buffered visitor replay."""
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
for f in (src/"error_body.rs",src/"keys.rs",src/"error_code.rs",src/"message.rs",src/"data.rs",src/"data_map.rs",src/"tests/data_map.rs",src/"raw_json.rs",src/"tests/raw_json.rs",src/"raw_array.rs",src/"tests/raw_array.rs",src/"raw_number.rs",src/"tests/raw_number.rs",packet/"probe.rs"):
    print(f.relative_to(src) if f.is_relative_to(src) else f.name,sha(f.read_bytes()))
for tool in ("rustc","readelf"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
for row in check_output(["readelf","-SW",target],text=True).splitlines():
    if " .text " in row or " .rodata " in row:
        print(row)
        f = row.split()
        assert int(f[3],16)-int(f[4],16)==(4096 if ".text" in row else 0)
frames = [r for r in check_output(["readelf","-wf",target],text=True).splitlines() if " FDE " in r]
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
start,end=0x1700d90,0x1700efd
ins={}
for lo,hi in [(0x1705620,0x170574f),(0x1700ad0,0x1700bd0),(0x16b5100,0x16b56e3),(start,end),(0x1700f00,0x17019de),(0x16ffc80,0x16ffce6),(0x17009c0,0x1700a07)]:
    for pc,i in decode(lo,hi).items():
        ins[pc]=i
        if lo!=0x16b5100 or pc==0x16b5205: show(i)
def imm(pc): return ins[pc].operands[-1].imm
assert imm(0x16b5205)==start and imm(0x1700ddd)==0x1700f00
mask=imm(0x1700e41)
assert mask==imm(0x1700f40) and imm(0x1700e55)==imm(0x1700f55)==32
space=bytes(i for i in range(33) if mask>>i&1)
table=0x1700fa9+ins[0x1700fa2].disp
jumps=[table+x for x in struct.unpack_from('<33i',b,table)]
print(hex(table),b[table:table+132].hex(),space.hex())
words={}
for first,entry,rest in [(102,0x17011c6,[0x17011ea,0x1701209,0x1701229,0x1701249]),
                         (110,0x1701258,[0x170127c,0x170129b,0x17012bb]),
                         (116,0x17012d2,[0x17012f6,0x1701315,0x1701335])]:
    assert jumps[first-91]==entry
    words[first]=bytes([first]+[imm(pc) for pc in rest])
assert list(words.values())==[b'false',b'null',b'true']
eof,bad,invalid,extra=map(imm,[0x17014a3,0x1701857,0x1701865,0x1700e78])
assert imm(0x1700f79)==eof and imm(0x1700e8f)==0x16ffc80 and imm(0x17014b4)==0x17009c0
assert imm(0x16ffca6)==imm(0x17009d6)==0x5c56920
def err(tag,pos): return struct.pack('<BH',tag,pos)
start,end=0x1705620,0x170574f
assert jumps[0]==0x1700fb3 and imm(0x1701087)==start
assert imm(0x17010aa)==0x1700f00 and imm(0x1701607)==0x1700ad0
assert imm(0x1705645)==mask and imm(0x1705713)==imm(0x170569d)==imm(0x1700b7e)==93
limit=imm(0x1700dd3)>>8
close,comma=imm(0x170569d),imm(0x17056b9)
missing,after,sep,trailing,deep=map(imm,[0x1705676,0x1705700,0x1705729,0x1705737,0x170188e])
assert ins[0x1700fc7].mnemonic=='dec' and imm(0x1700fcd)==0x170188e
start,end=0x1700040,0x17001c7
for lo,hi in [(start,end),(0x16ffcf0,0x1700032),(0x5c51b90,0x5c51d67),(0x5c52670,0x5c526b7)]:
    for pc,i in decode(lo,hi).items():
        ins[pc]=i
        show(i)
assert imm(0x170114b)==imm(0x17011a2)==start and imm(0x170119d)==1
assert imm(0x1700158)==imm(0x1700167)==0x16ffcf0
assert imm(0x170009b)==0x16ffc80 and imm(0x1700183)==0x17009c0
assert imm(0x5c51d47)==0x5c52670 and imm(0x5c52686)==0x5c56920
relocs=check_output(['readelf','-rW',target],text=True).splitlines()
def relative(pc):
    i=ins[pc]
    slot=pc+i.size+i.disp
    row,=(r for r in relocs if r.startswith(f'{slot:016x} '))
    print(row)
    assert 'R_X86_64_RELATIVE' in row
    return int(row.split()[-1],16)
assert relative(0x170012c)==0x5c51b90
powers=relative(0x5c51cbe)
assert powers==0x945558
length=imm(0x5c51c7a)
table=b[powers:powers+8*length]
print('power table',sha(table))
scale=struct.unpack('<309d',table)
assert scale==tuple(float(10**k) for k in range(length))
for addr in (0x451210,0x450170,0x4559c0):
    print(hex(addr),b[addr:addr+16].hex())
maximum=(imm(0x17000b3)+1)*10+imm(0x170011c)
number=imm(0x1700084)
overflow=imm(0x5c51d30)
assert maximum==2**64-1 and number==imm(0x17001af)==13 and overflow==14
import re,math
def numeric(x,i,mutate):
    neg=x[i]==imm(0x1701128)
    i+=neg
    if i==len(x):return err(eof,i),None
    m=re.compile(rb'[0-9]+').match(x,i)
    if not m:return err(number,i+1),None
    digits=m[0]
    if digits.startswith(b'0') and len(digits)>1:return err(number,i+2),None
    j=m.end()
    if x[j:j+1] in (b'.',b'e',b'E'):return err(255,j),None
    k=min(len(digits),20)
    if int(digits[:k])>maximum:k-=1
    n=int(digits[:k])
    if k==len(digits):
        if not neg:return struct.pack('<BQ',1,n),j
        if 0<n<=2**63:return struct.pack('<Bq',2,-n),j
    e=len(digits)-k
    v=float(n)*scale[e] if e<length else math.inf
    if mutate:v=float(digits)
    if math.isinf(v):return err(overflow,j),None
    return struct.pack('<Bd',0,-v if neg else v),j
# Independent stack machine. States are first item, separator, required item.
def oracle(x,mutate=False):
    stack=[]
    out=bytearray()
    i=0
    n=len(x)
    while True:
        while i<n and x[i] in space:i+=1
        c=x[i] if i<n else None
        if not stack and out:
            return err(extra,i+1) if c!=None else bytes(out)
        if stack:
            state=stack[-1]
            if c==None:return err(after if state==2 else missing,n)
            if c==close:
                if state==2:return err(trailing,i+1)
                stack.pop()
                out.append(c)
                i+=1
                continue
            if state==1:
                if c!=comma:return err(sep,i+1)
                stack[-1]=2
                i+=1
                continue
            stack[-1]=1
        if c==91:
            if len(stack)+1==limit:return err(deep,i+1)
            stack.append(0)
            out.append(c)
            i+=1
        elif c is not None and c in b"0123456789-":
            data,i=numeric(x,i,mutate)
            if i is None:return data
            out.extend(data)
        elif c in words:
            for letter in words[c]:
                if i==n:return err(eof,n)
                i+=1
                if x[i-1]!=letter:return err(bad,i)
            out.append({110:101,102:102,116:103}[c])
        elif c==None:return err(eof,n)
        elif c in b'0123456789-"{':return err(255,i)
        else:return err(invalid,i+1)
stream=bytearray()
expected=bytearray()
changed=count=0
def case(x):
    global changed,count
    count+=1
    stream.extend(struct.pack('<H',len(x))+x)
    result=oracle(x)
    expected.extend(result)
    changed+=result!=oracle(x,True)
for k in range(1,5):
    for tokens in product(b'019-!e. ,]',repeat=k):
        x=bytes(tokens)
        case(x)
        case(b'[null,['+x+b'],true]')
for limit_value in [2**53,2**63,maximum,maximum//10,10**20]:
    for delta in range(-512,513):
        for sign in (b'',b'-'):
            x=sign+str(limit_value+delta).encode()
            case(x)
            case(b'[0,'+x+b',-0]')
for k in range(1,351):
    for lead in (b'1',b'17976931348623157',b'9'):
        for tail in (b'0',b'9'):
            case(b'-'+lead+tail*k+b'!')
            case(lead+tail*k)
for a,c in product(range(128),repeat=2):
    case(b'-'+bytes([a,c]))
    case(b'[12'+bytes([a,c])+b']')
assert changed
print('direct float differences',changed,'input',sha(stream),'expected',sha(expected))
target_body=b[start-4096:end-4096]
with TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'probe'
    for level in ('0','3'):
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        got=check_output([exe],input=stream)
        if got!=expected:
            print(next(i for i,(a,b) in enumerate(zip(got,expected)) if a!=b))
            raise AssertionError
        sym,=(r for r in check_output(['nm','-SC',exe],text=True).splitlines() if r.endswith(' probe::arrays::integer'))
        addr,size=[int(x,16) for x in sym.split()[:2]]
        sec,=(r.split() for r in check_output(['objdump','-h',exe],text=True).splitlines() if ' .text ' in r)
        off=addr-int(sec[3],16)+int(sec[5],16)
        code=exe.read_bytes()[off:off+size]
        assert len(code)==size
        print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label='probe::arrays::integer',dependency='shared serialization inferred',source_sha256=sha((src/'raw_number.rs').read_bytes()),opt=level,cases=count,actual=sha(got),raw_equal=target_body==code,compiler_hex=code.hex(),file_offset=off,compiler_size=size,compiler_sha256=sha(code),masks=[]), sort_keys=True))
