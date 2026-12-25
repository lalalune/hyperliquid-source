"""Static operand checks and byte provenance across the writer / IndexMap ABI."""
from pathlib import Path
import hashlib, struct, subprocess, tempfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_IMM
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921",digest,"python3 -B",packet.relative_to(Path.cwd())/"replay.py")
elf = ELFFile(target.open("rb"))
def read(a,n):
    elf.stream.seek(next(elf.address_offsets(a,n)))
    return elf.stream.read(n)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ends = {int(x[0],16):int(x[1],16) for line in open("work/index/node-115-fde.tsv")
        if (x:=line.split())[0].startswith("0x")}
writers = [0x26eb830,0x26ebe80,0x26ec100]
bodies = {}
for a in writers+[0x273bf30,0x2e3ed10,0x2b6cb40,0x26f3fc0,0x26ae950,0x2eabb50]:
    b = ends[a]
    ops = list(md.disasm(read(a,b-a),a))
    assert ops[-1].address+ops[-1].size==b
    bodies[a]=ops
    print(f"fde {a:x}..{b:x} insns={len(ops)}")
D={i.address:i for ops in bodies.values() for i in ops}
def ins(a):
    return D[a].mnemonic+" "+D[a].op_str
def check(a,s):
    assert ins(a)==s,(hex(a),ins(a),s)
def rip(i):
    return i.address+i.size+i.operands[-1].mem.disp
def slot(a,addr):
    assert rip(D[a])==addr and D[a].mnemonic in ('call','jmp')
rela={a:(b,c) for a,b,c in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())}
for a,dest in [(0x64df480,0x6355830),(0x64df4a0,0x635de30),(0x64e4d08,0x2eabb50),(0x64e0b08,0x5c54800)]:
    assert rela[a]==(8,dest)
for a,name in [(0x64df9f8,'bcmp'),(0x64df508,'memcpy')]:
    info,_=rela[a]
    assert info&0xffffffff==6 and elf.get_section_by_name('.dynsym').get_symbol(info>>32).name==name

def callers():
    check(0x2e3fb58,"call 0x273bf30")
    counts=dict.fromkeys(writers,0)
    ops=bodies[0x273bf30]
    for j,i in enumerate(ops):
        if i.mnemonic!='call' or i.operands[0].type!=CS_OP_IMM: continue
        w=i.operands[0].imm
        if w==0x26ec2b0:
            tag=read(rip(ops[j-4]),ops[j-1].operands[1].imm).decode()
        if w not in counts: continue
        counts[w]+=1
        args=ops[j-5:j]
        key=next(rip(k) for k in args if k.mnemonic=='lea' and k.op_str.startswith('rsi, [rip'))
        n=next(k.operands[1].imm for k in args if k.mnemonic=='mov' and k.op_str.startswith('edx,'))
        assert any(k.op_str=='rdi, rsp' for k in args)
        off=0
        for k in args:
            if k.mnemonic=='add' and k.op_str.startswith('r14,'): off=k.operands[1].imm
            if k.mnemonic=='lea' and k.op_str.startswith('rcx, [r14'): off=k.operands[1].mem.disp
        assert any(k.op_str=='rcx, r14' or k.op_str.startswith('rcx, [r14') for k in args)
        after=ops[j+1]
        if after.mnemonic=='jmp': assert after.operands[0].imm in (0x273e73d,0x273e7ff)
        else:
            check(after.address,'test rax, rax')
            check(ops[j+2].address,'jne 0x273e746')
        print(f"{i.address:x} {tag}.{read(key,n).decode()} +{off:#x} -> {w:x}")
    assert list(counts.values())==[13,2,5]
    check(0x273e740,'je 0x273e808')
    check(0x273e802,'jne 0x273e746')
    check(0x273e750,'call 0x2780510')

# Propagate distinct byte labels across linear MOV slices. Address bases
# denote separate objects. No captured instructions are run.
def lanes(start,end,bases,mem,regs=None):
    regs={} if regs is None else regs
    def addr(o):
        m=o.mem
        return bases[(i.reg_name(m.base),i.reg_name(m.index))]+m.disp
    while start<end:
        i=D[start]
        assert i.mnemonic.startswith('mov'),ins(start)
        dst,src=i.operands
        if src.type==CS_OP_MEM:
            at=addr(src)
            data=[mem[at+x] for x in range(src.size)]
        else: data=regs[i.reg_name(src.reg)]
        assert len(data)==dst.size
        if dst.type==CS_OP_MEM:
            mem.update(enumerate(data,addr(dst)))
        else: regs[i.reg_name(dst.reg)]=data
        start+=i.size
    assert start==end
def labels(mem,a,n):
    return [mem[a+k] for k in range(n)]
def base(**kw):
    return {(r,None):v for r,v in kw.items()}

def flow():
    check(0x2b6cb4d,'mov r15, rcx')
    check(0x2b6cb50,'mov r12, rdx')
    check(0x2b6cd05,'call 0x26f3fc0')
    check(0x2b6ccf7,'lea rcx, [rsp + 0x50]')
    check(0x2b6ccfc,'mov r8, rsp')
    val=list(range(72))
    key=list(range(72,96))
    m=dict(enumerate(val+key,1000))
    lanes(0x2b6ccb4,0x2b6ccf7,base(r15=1000,r12=1072,rsp=0),m)
    assert labels(m,0,72)==val and labels(m,80,24)==key
    check(0x26f3fd1,'mov qword ptr [rsp + 0x18], r8')
    check(0x26f3fdc,'mov qword ptr [rsp + 0x30], rdi')
    check(0x26f40d8,'imul rbp, r14, 0x68')
    check(0x26f40dc,'cmp r15, qword ptr [rdx + rbp + 0x10]')
    check(0x26f40e1,'jne 0x26f40a0')
    slot(0x26f40f9,0x64df9f8)
    check(0x26f4114,'test eax, eax')
    check(0x26f4116,'jne 0x26f40a0')
    check(0x26f4118,'jmp 0x26f419f')
    check(0x26f41ba,'mov rbx, qword ptr [rsp + 0x30]')
    check(0x26f41e7,'mov rcx, qword ptr [rsp + 0x18]')
    old=list(range(100,172))
    m=dict(enumerate(old,24))|dict(enumerate(val,300))
    b=base(rbx=200,rcx=300)|{('rax','rbp'):0}
    check(0x26f41b5,'mov rcx, qword ptr [rax + rbp + 0x58]')
    lanes(0x26f41bf,0x26f41e7,b,m,{'rcx':labels(m,88,8)})
    lanes(0x26f41ec,0x26f4218,b,m)
    assert labels(m,208,72)==old and labels(m,24,72)==val
    check(0x26f4218,'mov qword ptr [rbx], r14')
    check(0x26f4226,'je 0x26f4235')
    slot(0x26f422f,0x64df4a0)
    # Staged append and new-key reply.
    m=dict(enumerate(val,400))
    lanes(0x26f430f,0x26f434a,base(rcx=400,rsp=0),m)
    m.update(enumerate(key,0x78))
    m.update(enumerate(['hash']*8,0xd8))
    check(0x26f4369,'imul rcx, rbx, 0x68')
    lanes(0x26f436d,0x26f43c4,base(rsp=0)|{('rax','rcx'):600},m)
    assert labels(m,600,104)==key+val+['hash']*8
    check(0x26f43c4,'inc rbx')
    check(0x26f43c7,'mov qword ptr [r12 + 0x10], rbx')
    check(0x26f43d1,'mov qword ptr [rbx], r14')
    check(0x26f43de,'mov qword ptr [rbx + 8], rax')
    none=D[0x26f43d4].operands[1].imm & ((1<<64)-1)
    for w in writers:
        ops=bodies[w]
        j=next(j for j,i in enumerate(ops) if ins(i.address)=='call 0x2b6cb40')
        check(ops[j-4].address,'lea rdi, [rsp + 0x20]')
        check(ops[j-3].address,'lea rdx, [rsp + 8]')
        check(ops[j-1].address,'mov rsi, r14')
        m=dict(enumerate(old,0x28))
        lanes(ops[j+1].address,ops[j+11].address,base(rsp=0),m)
        assert labels(m,0x70,72)==old
        reg='r12' if w==writers[2] else 'rbp'
        check(ops[j+11].address,'add '+reg+', 5')
        check(ops[j+12].address,'cmp qword ptr [rsp + 0x70], '+reg)
        check(ops[j+13].address,f'je {ops[j+16].address:#x}')
        check(ops[j+14].address,'lea rdi, [rsp + 0x70]')
        check(ops[j+15].address,'call 0x26ae950')
        check(ops[j+16].address,'xor eax, eax')
        assert any(ins(i.address)==f'movabs {reg}, 0x8000000000000000' for i in ops)
    return none

def contracts():
    # Value creation, key state, error return and scalar cleanup.
    for a,op in {
        0x26eb8f0:'mov r12, qword ptr [r15 + 0x10]',
        0x26eb908:'mov r13, qword ptr [r15 + 8]',
        0x26eb932:'mov r15d, 1',
        0x26eb938:'lea rax, [rbp + 3]',
        0x26eb944:'mov qword ptr [rsp + 0xc8], r12',
        0x26eb94c:'mov qword ptr [rsp + 0xd0], r15',
        0x26eb954:'mov qword ptr [rsp + 0xd8], r12',
        0x26ebf40:'cmp byte ptr [r15], 1',
        0x26ebf44:'jne 0x26ebf8b',
        0x26ebf46:'inc r15',
        0x26ebf60:'mov esi, 0x2a',
        0x26ebf65:'mov ecx, 0x14',
        0x26ebf6d:'xor r8d, r8d',
        0x26ebf8b:'mov rax, rbp',
        0x26ebf8e:'jmp 0x26ec01a',
        0x26ec016:'lea rax, [rbp + 3]',
        0x26ec01a:'mov qword ptr [rsp + 0xc0], rax',
        0x26ec131:'movzx r13d, byte ptr [rcx]',
        0x26ec1c0:'lea rax, [r12 + 1]',
        0x26ec1c5:'mov qword ptr [rsp + 0xb8], rax',
        0x26ec1cd:'mov qword ptr [rsp + 0xc0], r13',
        0x26ae95b:'mov r15, qword ptr [rdi]',
        0x26ae96c:'xor rcx, r15',
        0x26ae977:'cmovs rax, rcx',
        0x26ae97b:'cmp rax, 3',
        0x26ae97f:'jae 0x26ae990',
        0x26ae993:'je 0x26ae9cb',
        0x26ae9cb:'mov rsi, qword ptr [rbx + 8]',
        0x26ae9cf:'test rsi, rsi',
        0x26ae9d2:'je 0x26ae981',
        0x26ae9d4:'mov rdi, qword ptr [rbx + 0x10]',
        0x26ae9d8:'jmp 0x26aea58',
        0x26aea58:'xor edx, edx',
        0x26f3fd6:'mov r12, rcx',
        0x26f402d:'mov rax, qword ptr [r12 + 8]',
        0x26f4032:'mov qword ptr [rsp + 0x20], rax',
        0x26f4037:'mov qword ptr [rsp + 0x10], r12',
        0x26f403c:'mov r15, qword ptr [r12 + 0x10]',
        0x26f40e7:'mov rsi, qword ptr [rax + 8]',
        0x26f40eb:'mov rdi, qword ptr [rsp + 0x20]',
        0x26f40f6:'mov rdx, r15',
        0x26f421b:'mov rax, qword ptr [rsp + 0x10]',
        0x26f4220:'mov rsi, qword ptr [rax]',
        0x26f4223:'test rsi, rsi',
        0x26f4228:'mov rdi, qword ptr [rsp + 0x20]',
        0x26f422d:'xor edx, edx',
        0x26f42f0:'mov qword ptr [rsp + 0x78], rbp',
        0x26f42fa:'mov qword ptr [rsp + 0x80], rcx',
        0x26f4302:'mov qword ptr [rsp + 0x88], r15',
        0x26f434f:'mov qword ptr [rsp + 0xd8], rcx',
    }.items(): check(a,op)
    slot(0x26aea68,0x64df4a0)
    slot(0x26ebf70,0x64e4d08)
    for w in writers:
        ops=bodies[w]
        slots=[rip(i) for i in ops if i.mnemonic=='call' and i.operands[0].type==CS_OP_MEM]
        for s in [0x64df480,0x64df508,0x64df4a0,0x64e0b08]: assert s in slots
        j=next(j for j,i in enumerate(ops) if i.mnemonic=='jo')
        check(ops[j-1].address,'cmp rax, qword ptr [rdi]')
        check(ops[j-2].address,'xor eax, eax')
        check(ops[j].operands[0].imm,'cmp rbx, 0x1e')
        e=next(j for j,i in enumerate(ops) if i.mnemonic=='call' and
               i.operands[0].type==CS_OP_MEM and rip(i)==0x64e0b08)
        check(ops[e-4].address,'mov qword ptr [rsp + 0x20], 0xa')
        check(ops[e-2].address,'xor esi, esi')
        check(ops[e-1].address,'xor edx, edx')

def expected():
    none=flow()
    sign=D[0x26ae95e].operands[1].imm+D[0x26ae968].operands[1].imm
    assert none==sign+5
    stride=D[0x26f40d8].operands[2].imm
    offset=D[0x26f41c3].operands[1].mem.disp
    reply=D[0x26f41e3].operands[0].mem.disp
    width=D[0x26f41bf].operands[0].mem.disp+8-reply
    yield f"layout {stride} {offset} {offset+width} {reply+width} {reply}"
    text=sign+D[0x26eb938].operands[1].mem.disp
    flag=sign+D[0x26ec1c0].operands[1].mem.disp
    size=D[0x26ebf60].operands[1].imm
    for words in [[text,0,1,0],[text,2,77,2],[sign,0,0,0],[text,size,77,size],
                  [flag,0,0,0],[flag,1,0,0]]:
        for tag,cap in [(none,0),(sign,0),(flag,0),(text,0),(text,8)]:
            displaced=tag!=none
            releases=[22] if displaced else []
            if tag^sign==D[0x26ae97b].operands[1].imm and cap: releases.append(55)
            yield f"2 1 {11 if displaced else 22} {words} {int(displaced)} {releases}"

def controls():
    # Mutations are made on isolated decoded copies after the digest check.
    for a,mask,name in [(0x26f41e3,8,'reply offset'),(0x26ec1fc,8,'writer reload'),
                        (0x26f43d4,1,'None tag'),(0x26ec23a,1,'drop branch'),
                        (0x2b6cd05,1,'adapter destination')]:
        original=D[a]
        raw=bytearray(original.bytes)
        raw[{0x26ec23a:0,0x26f43d4:2}.get(a,-1)]^=mask
        D[a]=next(md.disasm(bytes(raw),a))
        try:
            list(expected())
        except (AssertionError,KeyError) as err:
            print(f"reject {name} {a:x} {original.bytes.hex()} -> {raw.hex()} {type(err).__name__}")
        else: raise AssertionError(name)
        finally: D[a]=original

if not __debug__: raise RuntimeError('enable assertions')
callers()
contracts()
oracle=list(expected())
with tempfile.TemporaryDirectory(dir='work') as tmp:
    exe=Path(tmp)/'model'
    subprocess.run(['rustc','+1.95.0','--edition=2024','-O',packet/'model.rs','-o',exe],check=True)
    actual=subprocess.check_output([exe],text=True).splitlines()
assert len(actual)==len(oracle)
for i,(want,got) in enumerate(zip(oracle,actual)):
    assert want==got,(i,want,got)
    print(f"{i:02} equal {got}")
controls()
