"""Read key dispatch and compare its call sequences to independent Rust."""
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
for f in (src/"keys.rs",packet/"probe.rs"):
    print(f.name,sha(f.read_bytes()))
for tool in ("rustc","readelf"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
for row in check_output(["readelf","-SW",target],text=True).splitlines():
    if " .text " in row or " .rodata " in row:
        print(row)
        f = row.split()
        assert int(f[3],16)-int(f[4],16)==(4096 if ".text" in row else 0)
frames = check_output(["readelf","-wf",target],text=True).splitlines()
from capstone.x86 import X86_OP_IMM, X86_OP_REG
import struct

md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
# Endpoints stop before duplicate guards, loop advance or invalid-type helper.
specs = [
 (0x16fdba0,0x16fdf82,0x16fdbe0,0x47ddf4,0x16fdc0e,'r14',0,
  {0x16fdca9:'Result',0x16fdc00:'Ignore',0x16fdf6c:'InvalidType'},0x16fdf7b),
 (0x16fdf90,0x16fe4d2,0x16fdff4,0x47de88,0x16fe01e,'r12',0,
  {0x16fe0b9:'Error',0x16fe010:'Ignore',0x16fe424:'InvalidType'},0x16fe43e),
 (0x16fe920,0x16ff3b2,0x16fe985,0x47def4,0x16feabe,'r12',32,
  {0x16febfc:'Code',0x16fec63:'Message',0x16fecc7:'Data',
   0x16feab0:'Ignore',0x16ff17d:'InvalidType'},0x16ff19d)]
cases = [(i,0,0,b'') for i in range(256)]
cases += [(1,i,1,b'') for i in range(256)]
cases += [(4,1,i,b'') for i in (0,1,2,3,4,255,256,257,258,2**32,2**63,2**64-1)]
for tag in range(12,16):
    for key in (b'result',b'error',b'code',b'message',b'data'):
        cases.extend((tag,0,0,k) for k in [key,key[:-1],key+b'\0']+
                     [key[:j]+bytes([c])+key[j+1:] for j in range(len(key)) for c in (0,255,key[j]^32)])

def reg(i,r):
    name=i.reg_name(r)
    return {'al':'rax','eax':'rax','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi'}.get(name,name)

def classify(case,corrupt=0):
    # Evaluate only the integer predicates over synthetic slots. No native target code.
    tag,byte,word,data=case
    ptr=0x10000
    slots={0:tag,1:byte,8:word}
    if tag in range(12,16):
        offset=16 if tag%2==0 else 8
        slots.update({offset:ptr,offset+8:len(data)})
    regs={base:bias,table_reg:table}
    pc=entry
    def read(o):
        mask=(1<<(8*o.size))-1
        if o.type==X86_OP_IMM:
            return o.imm
        if o.type==X86_OP_REG:
            return regs[reg(i,o.reg)]&mask
        m=o.mem
        if m.index:
            a=regs[reg(i,m.base)]+regs[reg(i,m.index)]*m.scale+m.disp
            assert table<=a<table+60 or 0x47df30<=a<0x47df40
            return struct.unpack_from('<i',b,a)[0]
        a=regs[reg(i,m.base)]+m.disp
        if a<ptr:
            return slots[a]&mask
        assert a+o.size<=ptr+len(data)
        return int.from_bytes(data[a-ptr:a-ptr+o.size],'little')

    for _ in range(80):
        if pc in ends:
            return ends[pc]
        i=ins[pc]
        seen.add(pc)
        pc+=i.size
        op=i.mnemonic
        if op=="nop":
            continue
        dst,*args=i.operands
        name=reg(i,dst.reg) if dst.type==X86_OP_REG else None
        if op in ('mov','movzx','movsxd'):
            regs[name]=read(args[0])
        elif op=='lea':
            regs[name]=pc+i.disp
        elif op=='dec':
            regs[name]=(read(dst)-1)&0xffffffff
        elif op=='cmp':
            diff=read(dst)-read(args[0])
        elif op=='cmovae':
            if diff>=0:
                regs[name]=read(args[0])
        elif op in ('add','xor','or'):
            x,y=read(dst),read(args[0])
            diff=regs[name]={'add':x+y,'xor':x^y,'or':x|y}[op]
        elif op=='jmp':
            pc=read(dst)
        elif op in ('je','jne','ja'):
            if {'je':diff==0,'jne':diff!=0,'ja':diff>0}[op] != (i.address==corrupt):
                pc=read(dst)
        else:
            raise ValueError(op)
    raise AssertionError('unbounded path')

columns=[]
for start,end,load,table,entry,base,bias,ends,invalid in specs:
    row,=(r for r in frames if f'pc={start:016x}..' in r)
    assert row.endswith(f'..{end:016x}')
    raw=b[start-4096:end-4096]
    print(row,sha(raw))
    ins={i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in ins.values())==len(raw)
    lea=ins[load]
    assert lea.mnemonic=='lea' and load+lea.size+lea.disp==table
    table_reg=lea.reg_name(lea.operands[0].reg)
    assert ins[invalid].mnemonic=='call' and ins[invalid].operands[0].imm==0x1704de0
    seen=set()
    col=[classify(c) for c in cases]
    columns.append(col)
    for addr,n in [(table,15)]+([(0x47df30,4)] if bias else []):
        print(hex(addr),b[addr:addr+4*n].hex())
        targets=[addr+x for x in struct.unpack_from(f'<{n}i',b,addr)]
        assert set(targets)<=seen|ends.keys()
        print('targets',*[hex(x) for x in targets])
    for a in sorted(seen|ends.keys()|{load,invalid}):
        i=ins[a]
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str,ends.get(a,'-'))
    # Invert the equality edge after the packed string comparison.
    edge={0x47ddf4:0x16fdca3,0x47de88:0x16fe0b3,0x47def4:0x16fec5d}[table]
    flips=sum(classify(c,edge)!=v for c,v in zip(cases,col))
    assert flips
    print('inverted',hex(edge),'mismatches',flips)

inputs=''.join(f'{t} {v} {w} {k.hex()}\n' for t,v,w,k in cases)
expected=[' '.join(row) for row in zip(*columns)]
print('cases',len(cases),'input',sha(inputs.encode()),'expected',sha(('\n'.join(expected)+'\n').encode()))
for c,r in zip(cases,expected):
    if c[0]<=16 and c[1]<4 and len(c[3])==0 or c[0]==12 and c[3] in (b'code',b'message',b'data',b'result',b'error'):
        print(c,r)
for level in ('0','3'):
    with TemporaryDirectory(dir='work') as tmp:
        exe=Path(tmp)/'probe'
        check_output(['rustc','--edition=2021','-Copt-level='+level,packet/'probe.rs','-o',exe])
        actual=check_output([exe],input=inputs,text=True)
        assert actual.splitlines()==expected
        print('opt',level,'matched',len(expected)*3,'decisions',sha(actual.encode()))
