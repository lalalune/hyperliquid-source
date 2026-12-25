"""Receiver and child-slot projections through the first two levels of dispatch."""
from collections import Counter
from functools import lru_cache
from capture import *

V = 0x14199b0
C = 0x14196d0
U64=(V,C)
ONE=0x459280
ZERO=0x459348
ROLES = {
    "locus":[0], "vector":[1,2], "reversed":[4,5,14,20,33,43],
    "tree_set":[7,44], "inline":[8,10,31,58],
    "f64":[12,25], "timestamp":[15,16,45], "word":[17,24,55],
    "byte":[23,38,46,50], "optional":[13,26,28,29,30,37,54],
    "map":[19,21,34,36,49], "one":[35,40,48], "deque":[52],
    "fields":[3,6,9,11,18,22,27,32,39,41,42,47,51,53,56,57],
}
TAGS={j:k for k,rows in ROLES.items() for j in rows}
FIELDS=("locus","fields","inline")


def disp(b,n):
    return f"[{b} + {literal(n)}]" if n else f"[{b}]"


def text(i):
    return (i.mnemonic+" "+i.op_str).rstrip()


def words(g,a):
    return [i for i in g.code(a) if i.mnemonic=="lea" and ref(i) is not None
            and g.slots.get(ref(i)+24) in g.ends and g.slots.get(ref(i)+32) in g.ends]


def guard(g,a,reg,k):
    tests=[i for i in g.code(a) if i.mnemonic=="cmp" and i.op_str.startswith(f"qword ptr [{reg} + 0x10], ")
           and i.operands[1].type==IMM and i.operands[1].imm==k]
    require(tests,"count guard")
    for i in tests:
        g.verify(a,{i.address-a:f"cmp qword ptr [{reg} + 0x10], {literal(k)}"})
    return [x.address for x in tests]


def group_calls(g,a):
    out=[]
    for i in g.code(a):
        if (i.mnemonic=="call" and i.operands[0].type==MEM
                and ref(i) is None and i.operands[0].mem.disp in (24,32)):
            out.append((i.operands[0].mem.disp,i.address,i.operands[0].mem.base))
            g.words.add((a,i.address-a))
    v,c=([t for t in out if t[0]==k] for k in (24,32))
    eq([i[2] for i in v],[i[2] for i in c],"same method base")
    return [(visit[1],ctor[1]) for visit,ctor in zip(v,c)]


@lru_cache(None)
def shape(g,init):
    a=g.terminal(init)
    if a in (C,0x14193f0,0x141a020):
        g.match(a,0xb,"mov r14, rdi","mov edi, 0x798",("call",0x6355830),
                "test rax, rax",f"je {a+0x1eb:#x}","mov rbx, rax",("call",0x160bee0))
        g.match(a,0x86,"mov edi, 0x8000",("call",0x6355830),"test rax, rax",f"je {a+0x1fb:#x}")
        g.match(a,0x11f,"mov qword ptr [rbx], 0x8000","mov qword ptr [rbx + 8], rax",
                "mov qword ptr [rbx + 0x10], 0","mov byte ptr [rbx + 0x18], 0")
        g.match(a,0x1cb,"mov qword ptr [r14 + 8], rbx","movabs rax, 0x8000000000000000",
                "mov qword ptr [r14], rax","mov rax, r14")
        return "leaf"
    if a==0x3d5e820:
        g.match(a,0xa,"mov rbx, rdi","mov edi, 0x798",("call",0x6355830),"test rax, rax",
                "je 0x3d5e91f","mov r14, rax",("call",0x160bee0))
        g.match(a,0xb5,"lea rdi, [rsp + 0x780]","mov rdx, rsp","mov esi, 0x8000",("call",0x141ad30),
                "lea rsi, [rsp + 0x780]","mov edx, 0x798","mov rdi, r14")
        eq(ref(g.index(a)[0xda]),0x64df508,"copy slot")
        g.match(0x141ad30,0x1a,"mov r15, rsi","mov rdi, rsi",("call",0x6355830),
                "test rax, rax","je 0x141ad96","mov rsi, r15","jmp 0x141ad65")
        g.match(0x141ad30,0x35,"mov qword ptr [rbx], rsi","mov qword ptr [rbx + 8], rax",
                "mov qword ptr [rbx + 0x10], 0","mov byte ptr [rbx + 0x18], 0")
        g.match(a,0xe0,"mov qword ptr [rbx + 8], r14","movabs rax, 0x8000000000000000",
                "mov qword ptr [rbx], rax","mov rax, rbx")
        return "leaf"
    if a==0x14ceaa0:
        g.match(a,0,"mov rax, rdi","mov qword ptr [rdi], 0","mov qword ptr [rdi + 8], 8",
                "mov qword ptr [rdi + 0x10], 0","ret")
        g.match(0x14ceac0,0,"mov al, 1","xor ecx, ecx","cmp rcx, qword ptr [rsi]",
                "jo 0x14cead2","xor eax, eax","cmp qword ptr [rsi + 0x10], 1","adc al, 3","ret")
        return 0
    n=g.index(a)[4].operands[1].imm//24
    require(0<n<60,"child count")
    k=literal(n)
    tail=g.ends[a]-16
    pc=g.match(a,0,"push rbx","mov rbx, rdi",f"mov edi, {24*n:#x}",("call",0x6355830),
               "test rax, rax",f"je {tail:#x}","movabs rcx, 0x8000000000000001")
    for j in range(n):
        pc=g.match(a,pc,f"mov qword ptr {disp('rax',24*j)}, rcx")
    pc=g.match(a,pc,f"mov qword ptr [rbx], {k}","mov qword ptr [rbx + 8], rax",
               f"mov qword ptr [rbx + 0x10], {k}","mov rax, rbx","pop rbx","ret")
    eq(pc+a,tail,"normal constructor")
    pc=g.match(a,pc,"mov edi, 8",f"mov esi, {24*n:#x}",("call",0x141e264))
    eq(pc+a,g.ends[a],"failure tail")
    return n


def bindings(g,a,n):
    """Unfold straight-line data/descriptor stores, including reuse of a metadata register."""
    regs={"rdi":("receiver",0),"rsi":("output",0)}
    out={}
    for i in g.code(a):
        ops=i.operands
        if i.mnemonic in ("sub","push"):
            require(i.mnemonic=="push" or i.op_str.startswith("rsp, "),"frame prolog")
            continue
        dst,src=ops
        reg=i.reg_name(dst.reg)
        if i.mnemonic=="mov" and dst.type==REG and src.type==REG:
            regs[reg]=regs[i.reg_name(src.reg)]
        elif i.mnemonic=="lea" and ref(i):
            regs[reg]=("table",ref(i))
        elif i.mnemonic=="lea" and i.reg_name(src.mem.base)=="rdi":
            require(not src.mem.index and regs["rdi"]==("receiver",0),"receiver base")
            regs[reg]=("receiver",src.mem.disp)
        elif i.mnemonic=="mov" and src.type==MEM and i.reg_name(src.mem.base)=="rdi":
            require(not src.mem.index and a==0x3d2a000,"capture indirection")
            regs[reg]=("capture",src.mem.disp)
        elif i.mnemonic=="add" and reg=="rdi":
            eq(regs["rdi"],("receiver",0),"base offset")
            regs["rdi"]=("receiver",src.imm)
        elif i.mnemonic=="mov" and dst.type==MEM:
            require(i.reg_name(dst.mem.base)=="rsp" and not dst.mem.index and dst.size==8
                    and src.type==REG and dst.mem.disp not in out,"unique field write")
            out[dst.mem.disp]=regs[i.reg_name(src.reg)]
        else:
            raise ValueError(f"field store {i.address:#x}")
        g.words.add((a,i.address-a))
        if len(out)==2*n:
            break
    off=min(out)
    eq(sorted(out),list(range(off,off+16*n,8)),"pair layout")
    fields=[]
    for j in range(n):
        (kind,d),(table,t)=out[off+16*j],out[off+16*j+8]
        eq((kind,table),("capture" if a==0x3d2a000 else "receiver","table"),"pair kinds")
        fields.append((d,t))
    return off,fields


def singletons(g,a,offset,n,locus):
    # Check all length words and the actual provenance of every pointer.
    # Locus builds two arrays. In three of the inlined loops the compiler
    # forwards the first pointer in rbp, keeping its length on the stack.
    code=g.code(a)
    counts=[i for i in code if i.mnemonic=="mov" and i.op_str.startswith("qword ptr [rsp")
            and i.operands[1].type==IMM and i.operands[1].imm==1]
    first=counts[0].operands[0].mem.disp-8
    for base in ((0x148,0x258) if locus else (first,)):
        stores={}
        for i in code:
            if i.mnemonic!="mov" or not i.op_str.startswith("qword ptr [rsp"):
                continue
            rel=i.operands[0].mem.disp-base
            if 0<=rel<16*n:
                require(rel not in stores and not rel%8,"duplicate group array write")
                stores[rel]=i
        require(len(stores) in (2*n-1,2*n),"incomplete group array")
        for j in range(n):
            p=base+16*j
            want=disp("rsp",offset+16*j)
            g.match(a,stores[16*j+8].address-a,f"mov qword ptr {disp('rsp',p+8)}, 1")
            if 16*j not in stores:
                require(j==0 and not locus,"forwarded first pair")
                op=one(i for i in code if text(i)==f"lea rbp, {want}")
                g.match(a,op.address-a,text(op),"xor edx, edx","inc r12")
                continue
            i=stores[16*j]
            r=i.operands[1]
            require(r.type==REG,"group pointer")
            reg=i.reg_name(r.reg)
            g.match(a,i.address-a,f"mov qword ptr {disp('rsp',p)}, {reg}")
            prior=next(z for z in reversed(code[:code.index(i)]) if r.reg in z.regs_access()[1])
            g.match(a,prior.address-a,f"lea {reg}, {want}")


def fields(g,row,a,role,n):
    off,pairs=bindings(g,a,n)
    # A single group per pointer. Inlined loops keep the first pair in a register.
    if role in ("locus","inline"):
        singletons(g,a,off,n,role=="locus")
    if role=="locus":
        eq([d for d,_ in pairs],list(range(0,128,8)),"Locus captures")
        guard(g,a,"rsi",n)
        g.match(a,0x510,"mov edx, 0x10",("call",0x3ddbda0))
        g.match(0x3ddbda0,0x83,("call",0x3ebe3f0))
        require(any(g.edge(i)==0x457ccb0 for i in g.code(0x3ebe3f0)),"Locus serial edge")
        calls=group_calls(g,0x457ccb0)*n
    elif role=="fields":
        call=one(i for i in g.code(a) if i.mnemonic=="call")
        f=g.edge(call)
        guard(g,f,"rdi",n)
        calls=group_calls(g,f)
        group=off+16*n
        stores=[i for i in g.code(a) if i.mnemonic=="mov" and i.operands[0].type==MEM
                and i.reg_name(i.operands[0].mem.base)=="rsp" and i.operands[0].mem.disp>=group]
        require(len(stores)==2*n,"singleton stores")
        for j in range(n):
            ptr,length=stores[2*j:2*j+2]
            actual=one(i for i in g.code(a) if i.address+i.size==ptr.address)
            g.match(a,actual.address-a,f"lea rcx, {disp('rsp',off+j*16)}",
                    f"mov qword ptr {disp('rsp',group+j*16)}, rcx",
                    f"mov qword ptr {disp('rsp',group+j*16+8)}, 1")
        g.match(a,call.address-a-3-(5 if group<128 else 8),f"lea rsi, {disp('rsp',group)}",
                "mov rdi, rax",("call",f))
    else:
        guard(g,a,"rsi",n)
        calls=group_calls(g,a)*n
    eq(len(calls),n,"per-child group")
    out=[]
    spans=[]
    for j,((d,t),pc) in enumerate(zip(pairs,calls)):
        size,align,_,_=g.table(t)
        addr=row["state_offsets"][j] if role=="locus" else row["state_offsets"][0]+d
        if role!="locus":
            require(0<=d<=row["size"]-size and d%align==0,"physical field")
            require(not any(lo<d+size and d<hi and size and hi>lo for lo,hi in spans),"field overlap")
            spans.append((d,d+size))
        out.append((t,pc,"one",f"state+{addr:#x}"))
    return out
@lru_cache(None)
def formulas():
    result={}
    for family in ("groups","visitors","maps","sets","shapes","enums","thunks"):
        name=("RE-009-node115-abci-root-thunk-visitors" if family=="thunks" else
              "RE-002-node115-elf-root-"+family)
        blob=prior(name)
        eq(blob["target_sha256"],TARGET,"prior compiler digest")
        for record in blob["records"]:
            model=blob["models"][record["model"]]
            result[record["start"]]=(model.get("kind",family),record,model)
    return result


@lru_cache(None)
def model(g,a):
    """Crosscheck existing generic body and every recorded role against this instance."""
    family,r,m=formulas()[a]
    src=bytes.fromhex(m["body"])
    x=g.body(a)
    eq((len(src),r["end"],old.sha(x)),(len(x),g.ends[a],r["sha256"]),"model scope")
    fixed=bytearray(x)
    for f,e in zip(m["fields"],r["edges"],strict=True):
        o=f["offset"]
        eq((src[o:o+4],f["addend"]),(bytes(4),-4),"compiler field")
        v=struct.unpack_from("<i",x,o)[0]+a+o+4
        require(f["kind"] in (2,4,9),"compiler RELA")
        if f["kind"]==9:
            v=g.slots[v]
        eq(v,e,f"compiler destination {a+o:#x}")
        fixed[o:o+4]=bytes(4)
    eq(bytes(fixed),src,"fixed field instructions")
    return family,r,m


def direct(g,a,role,n):
    calls=[(i.address,g.edge(i)) for i in g.code(a) if g.edge(i) in g.ends
            and not a<=g.edge(i)<g.ends[a]]
    guard(g,a,"rsi",n)
    if role=="one":
        if a==0x3d2a5f0:
            g.match(a,0x32,"mov edi, 0x48",("call",0x6355830),"test rax, rax","je 0x3d2a67d",
                    "mov r14, rax","mov qword ptr [rax], r15","mov qword ptr [rax + 0x18], r15",
                    "mov qword ptr [rax + 0x30], r15","mov rdi, rbx",("call",0x41c70d0),
                    "mov qword ptr [rbx], 3","mov qword ptr [rbx + 8], r14",
                    "mov qword ptr [rbx + 0x10], 3","mov rdi, r12")
            g.match(a,0x7c,("jmp",0x3c605b0))
            return [((0x3c605b0,None),(a+0x7c,a+0x32),"one","receiver")]
        eq(calls[1][1],0x41c70d0,"option drop")
        return [((calls[2][1],calls[0][1]),(calls[2][0],calls[0][0]),"one","receiver")]
    if role=="reversed":
        g.match(a,0x2d,"mov r12, rdi","lea r14, [rdi + 8]")
        g.match(a,0x5f,("call",V),"cmp al, 4","jne 0x46f4605","mov rdi, r12","add rbx, 0x18")
        return [((calls[j+1][1],calls[j][1]),(calls[j+1][0],calls[j][0]),"one",f"receiver+{d}")
                for j,d in ((0,8),(2,0))]
    # A present item takes two calls before writing 'one'. An absent item
    # skips child zero. Check both actual target branches and both data words.
    tag=g.index(a)[0x13]
    eq((tag.mnemonic,tag.operands[0].mem.disp),("cmp",0),"discriminant")
    branch=g.index(a)[0x16]
    eq(branch.mnemonic,"jne","presence guard")
    flipped=tag.operands[1].imm==2
    width=tag.operands[0].size
    eq((width,tag.operands[1].imm), ((4,2) if a==0x22a1740 else (1 if a==0x22a1970 else 4,1)),
       "presence type")
    split=branch.operands[0].imm
    g.words.update(((a,0x13),(a,0x16)))
    first=1 if flipped else 0
    make,visit=calls[first:first+2]
    eq((make[0]>=split,visit[0]>=split),(flipped,flipped),"presence path")
    g.match(a,visit[0]-a,("call",visit[1]),"cmp al, 4")
    value=[i for i in g.code(a) if i.mnemonic=="lea" and ref(i) in (ZERO,ONE)]
    eq([ref(i) for i in value],([ZERO,ZERO,ONE,ONE] if flipped else [ONE,ONE,ZERO,ZERO]),"presence words")
    require(value[1].address<split<=value[2].address,"literal branch")
    for i,w in ((ONE,1),(ZERO,0)):
        eq(g.read(".rodata",i,8),struct.pack("<Q",w),"presence value")
    for j in (2 if not flipped else 0,3):
        eq(calls[j][1],C,"presence constructor")
    eq(calls[4][1],V,"presence visitor")
    delta=0 if flipped else 1 if width==1 else 8
    if delta:
        g.match(a,0x38,"inc rdi" if delta==1 else "add rdi, 8")
    cond=f"u{width*8}"+("!=2" if flipped else "==1")
    return [((visit[1],make[1]),(visit[0],make[0]),cond,f"receiver+{delta}"),
            (U64,(calls[4][0],[calls[2 if not flipped else 0][0],calls[3][0]]),"one","presence")]


def collection(g,a,role,n):
    offset=0x10 if role in ("vector","tree_set") else 0x18
    length=one(i for i in g.code(a) if i.address-a<=0x1b and i.mnemonic=="mov"
               and i.op_str.endswith(f"qword ptr [rdi + {offset:#x}]"))
    g.words.add((a,length.address-a))
    by_name=[ref(i) for i in words(g,a)]
    groups=[g.edge(i) for i in g.code(a) if g.edge(i) in formulas()
            and formulas()[g.edge(i)][0]=="groups"]
    if groups:
        f=one(groups)
        eq(model(g,f)[1]["count"],n,"helper arity")
        guard(g,f,"rdi",n)
        calls=group_calls(g,f)
        eq(len(by_name),n,"group argument")
        eq(g.table(by_name[-1])[2:],U64,"u64 counter")
    else:
        guard(g,a,{"vector":"rsi","tree_set":"r13","deque":"rdx"}[role],n)
        eq(len(by_name),1,"inline item table")
        calls=group_calls(g,a)
        terminal=tuple(one(i.address for i in g.code(a) if g.edge(i)==t) for t in U64)
        by_name+=[U64]
        calls+=[terminal]
    eq(len(calls),n,"collection slot count")
    names=["key","value","length"] if role=="map" else ["item","length"]
    out=[]
    for pair,pc,name in zip(by_name,calls,names,strict=True):
        cardinality="one" if name=="length" else f"u64_at_{offset}"
        out.append((pair,pc,cardinality,name))
    return out


def nested(g,row):
    slot=row["slot"]
    role=TAGS[slot]
    t=row["table"]
    size,align,v,c=g.table(t)
    eq((row["visitor"],row["constructor"],row["size"],row["alignment"]),(v,c,size,align),"slot descriptor")
    a=g.terminal(v)
    arity=shape(g,c)
    expected={"fields":"visitors","vector":"lists","deque":"sets","tree_set":"sets","map":"maps",
              "optional":"shapes","one":"enums" if slot==35 else "shapes","reversed":"enums"}
    if role in expected:
        family,r,m=model(g,a)
        eq(family,expected[role],"receiver family")
        if role=="fields":
            eq((m["size"],m["align"],r["count"]),(size,align,arity),"field layout")
            helper=r["edges"][-1]
            eq(model(g,helper)[1]["count"],arity,"helper arity")
        if role=="optional":
            eq(m["shape"],"Option","conditional receiver")
    if role in FIELDS:
        children=fields(g,row,a,role,arity)
    elif role in ("vector","deque","tree_set","map"):
        children=collection(g,a,role,arity)
    elif role in ("one","optional","reversed"):
        children=direct(g,a,role,arity)
    else:
        eq(arity,"leaf","leaf constructor")
        eq(a,{"timestamp":0x141b1e0,"byte":0x1419d40,"f64":0x1419900,"word":V}[role],"leaf")
        return role,a,"leaf",[]
    eq(len(children),arity,"installed arity")
    records=[]
    for j,(binding,(vp,cp),count,source) in enumerate(children):
        if type(binding)==int:
            _,_,visit,init=g.table(binding)
            table=hex(binding)
        else:
            table="-"
            visit,init=binding
        n=shape(g,init) if init else 3
        g.body(visit)
        if n==0:
            eq(visit,0x14ceac0,"zero-child traversal")
        records.append(dict(slot=slot,child=j,source=source,items=count,table=table,visit_site=hex(vp),
            visit=hex(visit),create_site=','.join(hex(x) for x in cp) if type(cp)==list else hex(cp),
            create=hex(init) if init else "inline",shape=n))
    return role,a,arity,records
