"""RE-007 #3916. What node #115's MessagePack reader of `UserStates` builds, written back by its writer.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent


def load(name,packet):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/packet/"verify.py")
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


# The writer's window, its machine, the model of the bytes and the 70 states.
st=load("user_states_struct","RE-007-i3916-user-states-struct-115")
us,fp,rw,ro,x,p,require,digest,blob,put=st.us,st.fp,st.rw,st.ro,st.x,st.p,st.require,st.digest,st.blob,st.put
text,unsigned,signed,group,who=st.text,st.unsigned,st.signed,st.group,st.who
ROOT,WORK,CH=st.ROOT,st.WORK,st.CH
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==st.TARGET,"node #115")
WRITER,STRUCT=st.WRITER,st.STRUCT
READER=(0x1929ae0,0x192cc37)
# Size of the value the reader returns: the six fields lie at Clearinghouse
# +0x60..+0x148 for the writer (flag at +0x140, last set at +0x128).
SIZE=0xe8
M64=st.M64
ERR=TREE=1<<63
DEPTH=1024
POISON=x.POISON
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
MODEL=HERE/"model"
# Every function entered during the reads of this packet that the earlier packets
# do not list: entry -> end of its FDE. The writer's window enters none of them.
CALLEES={
    0x141c980:0x141c9f2,0x141e0e0:0x141e162,0x141e3a0:0x141e538,0x141e8f0:0x141e951,0x14b7aa0:0x14b7dbe,
    0x14ba530:0x14ba60a,0x16815e0:0x16817d7,0x1689420:0x168952a,0x17c3700:0x17c4318,0x17c79c0:0x17c81ad,
    0x17cb550:0x17cbea3,0x17d4770:0x17d513f,0x17d5a20:0x17d63ef,0x17d63f0:0x17d6d43,0x17e4bb0:0x17e4eb0,
    0x17f3ed0:0x17f48a3,0x17f48b0:0x17f54c8,0x17fbb40:0x17fbb9d,0x187a500:0x187a5da,0x1887a70:0x1887b3d,
    0x18bdb30:0x18bdbaa,0x18be070:0x18be118,0x18be120:0x18be1ba,0x18c0080:0x18c0899,0x18e0910:0x18e1e9a,
    0x191bf90:0x191d491,0x19ccaf0:0x19cd101,0x1a03ff0:0x1a0480e,0x1a212f0:0x1a23213,0x1a391d0:0x1a39df5,
    0x1a5cf60:0x1a5d779,0x1a70530:0x1a70e47,0x1a90990:0x1a920bc,0x1a94ba0:0x1a95521,0x1aa8e20:0x1aa9825,
    0x1adec90:0x1adf611,0x1adf620:0x1ae06e0,0x1b08aa0:0x1b097fa,0x1b0e450:0x1b0f2a4,0x1b65690:0x1b66011,
    0x1bc2bc0:0x1bc40bd,0x1c64f90:0x1c6592a,0x1cd52f0:0x1cd5b08,0x22c21c0:0x22c2326,0x22f9f70:0x22fa004,
    0x2325490:0x2325507,0x2326530:0x2326634,0x239e870:0x239e9e7,0x23bb7a0:0x23bb928,0x2447f90:0x244833a,
    0x246e3a0:0x246e42b,0x24ce620:0x24ce76e,0x25d7440:0x25d7451,0x26328c0:0x2632950,0x26c6b90:0x26c6c06,
    0x26dc590:0x26dc6a5,0x26edb00:0x26edfd8,0x26f1070:0x26f15f1,0x26f1f50:0x26f235a,0x26fa180:0x26fa2a0,
    0x27458f0:0x2745a4b,0x274e320:0x274e331,0x2813f90:0x281417a,0x2a34910:0x2a349ac,0x2a34bd0:0x2a34d14,
    0x2ac56b0:0x2ac5756,0x2ac7ff0:0x2ac80bd,0x2b41610:0x2b417e7,0x2b4ccf0:0x2b4d300,0x2b55160:0x2b556b7,
    0x2b56730:0x2b56ad3,0x2b6be00:0x2b6bfe5,0x2b6c180:0x2b6c339,0x2b6ceb0:0x2b6d02e,0x2d14c00:0x2d14cb3,
    0x2d49fb0:0x2d49fc0,0x2dad540:0x2dad6da,0x2eabce0:0x2eabed0,0x3046740:0x30467da,0x33e97f0:0x33e9aaf,
    0x33ee380:0x33ee678,0x33f75a0:0x33f785f,0x3402a30:0x3402cf7,0x3433aa0:0x3433d84,0x345d990:0x345dc88,
    0x345df60:0x345e2e0,0x346a7d0:0x346aa9b,0x3482410:0x34826c9,0x34861d0:0x3486558,0x348e980:0x348ec9e,
    0x36022b0:0x360232d,0x36cce90:0x36ccea9,0x36fbda0:0x36fbeac,0x36ff7a0:0x36ff8ac,0x3e99380:0x3e99a21,
    0x3eab650:0x3eabcf1,0x41e33f0:0x41e3473,0x42298f0:0x4229909,0x42e0b60:0x42e11ae,0x4359090:0x435914f,
    0x4369710:0x4369a85,0x43804e0:0x438097d,0x452a050:0x452a060,0x5c4f180:0x5c4f197,0x5c4f380:0x5c4f641}
# Relocated words the run reads: each holds an address inside the image.
SLOTS=(
    0x63f3d68,0x641cea8,0x641f1d0,0x644a810,0x64661f8,0x6482fb0,0x64df6c8,0x64df6e8,0x64dfca8,
    0x64dfeb0,0x64dfed0,0x64dff68,0x64e0a98,0x64e0bd0,0x64e2570,0x64e2580,0x64e2590,0x64e25d8,
    0x64e2628,0x64e2660,0x64e2668,0x64e2670,0x64e2748,0x64e2c58,0x64e3940,0x64e3e50,0x64e5148,
    0x64e6808,0x64e85d8,0x64ea3d8)
# Imports the reader's callees reach through the GOT, modelled here.
IMPORTS={0x64df9f8:"bcmp",0x64dfb50:"memcmp",0x64df568:"memmove"}
MARK=0x7700000200
# Reads of the thread-local hasher keys, which the interpreter cannot decode:
# site -> (bytes of the four instructions, xmm register, next instruction).
TLS={
    0x2b4cd24:('6441807f10000f84cd04000064410f100f6449ff07',1,0x2b4cd39),
    0x2b55196:('6441807f1000747164410f100f6449ff07',1,0x2b551a7),
    0x2b56761:('6441807c2410000f84a402000064410f100c246449ff0424',1,0x2b56779)}
KEYS=(0x0123456789abcdef,0xfedcba9876543210)
OTHER_KEYS=(0x1111111111111111,0x2222222222222222)


class Reader(st.UserStates):
    """The writer's machine plus the reader 0x1929ae0 and what it enters."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|{READER[0]}|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        for i,(slot,name) in enumerate(sorted(IMPORTS.items())):
            require(slot not in relative,f"{name} is an import")
            self.memory.statics[slot]=MARK+16*i
            self.slots[MARK+16*i]=getattr(self,name)
        for site,(raw,register,after) in TLS.items():
            require(blob(image,site,len(raw)//2).hex()==raw,f"thread-local site {site:#x}")
            row=x.Insn(site,after-site,"keys")
            row.data=register
            self.cache[site]=row
        self.hasher=KEYS
        self.step_limit=3_000_000

    def bcmp(self,c):
        a,b,n=c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX]
        c.regs[x.RAX]=int(self.memory.bytes_at(a,n)!=self.memory.bytes_at(b,n))

    def memcmp(self,c):
        a,b,n=c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX]
        left,right=self.memory.bytes_at(a,n),self.memory.bytes_at(b,n)
        c.regs[x.RAX]=((left>right)-(left<right))&0xffffffff

    def memmove(self,c):
        self.copy(c)

    def step(self,row):
        if row.op=="keys":
            # Model of `cmp byte fs:[..+0x10],0; je; movups xmm,fs:[..]; inc qword fs:[..]`:
            # the keys are taken as set, loaded, and the first one counted up.
            k0,k1=self.hasher
            self.xmm[row.data]=k0|k1<<64
            self.hasher=((k0+1)&M64,k1)
            self.unsupported_flags.update(("cf","of","zf","sf","pf"))
            return row.next
        return super().step(row)

    def read(self,raw,fill=POISON):
        """Run the reader on `raw`. Returns (address of the value, None) or (None, error text)."""
        m=self.memory
        source,record,out=self.take(len(raw)+16),self.take(0x40),self.take(SIZE+0x18)
        m.put_bytes(source,raw)
        # The reader's record, laid by hand: input pointer and length at +0x10
        # and +0x18, no marker held (+0x20 is 1), depth left at +0x22.
        put(m,record,fill,fill,source,len(raw))
        m.write(record+0x20,2,1)
        m.write(record+0x22,2,DEPTH)
        self.run(READER[0],{x.RDI:out,x.RSI:record})
        require(m.read(record,8)==fill and m.read(record+8,8)==fill,"record words +0 and +8 are not written")
        if m.read(out,8)==ERR:
            kind=m.read(out+8,1)
            require(kind==6,f"error kind {kind}")
            return None,m.bytes_at(m.read(out+0x18,8),m.read(out+0x20,8)).decode()
        require(m.read(record+0x18,8)==0,"input used up")
        require(m.read(record+0x22,2)==DEPTH,"depth restored")
        return out,None

    def trip(self,raw,fill=POISON):
        """Read `raw`, lay the value where the writer expects it, write it without and with names."""
        out,why=self.read(raw,fill)
        if why is not None:
            return why
        m=self.memory
        m.put_bytes(CH+0x60,m.bytes_at(out,SIZE))
        # What the reader built: the form of the open-interest map and the height of each tree.
        tree=m.read(out+0x90,8)==TREE
        height=lambda at: str(m.read(at+8,8)) if m.read(at,8) else "-"
        shape=f"oi={'tree/'+height(out+0x98) if tree else 'ring'},holders={height(out+0xb0)},ar={height(out+0xc8)}"
        return self.window(STRUCT,False),self.window(STRUCT,True),shape


# The model. A state is the tuple of the struct packet; `wire` writes it as
# given, `normal` is what the reader is expected to keep.
PREFIX=text("user_states")
TRACKER={False:fp.PLAIN+b"\x90",True:fp.NAMED+b"\x90"}


def wire(state,named,tracker=None):
    """The bytes of a state with sets and open interest in the order given."""
    rows,holders,flag,(_,oi),_,ar=state
    members=lambda v: group([text("0x"+a.hex()) for a in v])
    values=(us.listed(rows,named),members(holders),bytes([0xc2+flag]),
            group([b"\x92"+unsigned(a)+signed(s) for a,s in oi]),tracker or TRACKER[named],members(ar))
    if not named:
        return b"\x96"+b"".join(values)
    return b"\x86"+b"".join((b"" if name=="open_order_tracker" else text(name))+value
                              for name,value in zip(st.NAMES,values))


def normal(state):
    """None when a key repeats; otherwise open interest by asset, sets in byte order without repeats."""
    rows,holders,flag,(_,oi),tracker,ar=state
    users=[a for a,_ in rows]
    assets=[a for a,_ in oi]
    if len(set(users))<len(users) or len(set(assets))<len(assets):
        return None
    return (rows,tuple(sorted(set(holders))),flag,("ring",tuple(sorted(oi))),tracker,tuple(sorted(set(ar))))


QUIET=us.QUIET


def extra():
    """States beyond the 70 of the struct packet: (label, state)."""
    out=[]

    def add(label,**change):
        state=list(st.EMPTY)
        for name,v in change.items():
            state[("rows","holders","flag","oi","tracker","ar").index(name)]=v
        out.append((label,tuple(state)))

    row=lambda i,u: (who(i),(u,0,QUIET[2],0,0,0))
    add("holders,unsorted",holders=(who(3),who(1),who(2)))
    add("holders,repeat",holders=(who(3),who(1),who(3)))
    add("ar,unsorted",ar=(who(9),who(4)))
    add("ar,repeat",ar=(who(3),who(3)))
    add("users,repeat",rows=(row(1,5),row(2,6),row(1,9)))
    add("users,unsorted",rows=(row(9,1),row(2,2),row(5,3)))
    add("oi,unsorted",oi=("ring",((7,-5),(2,9),(4,1))))
    add("oi,repeat",oi=("ring",((7,1),(3,3),(7,2))))
    add("oi,repeat,same",oi=("ring",((7,1),(7,1))))
    for count in (63,64,65,66,200):
        add(f"oi={count}",oi=("ring",tuple(((i*37)%1009,(-1)**i*(i+1)) for i in range(count))))
    add("oi=65,repeat",oi=("ring",tuple((i%64,i+1) for i in range(65))))
    for count in (11,12,13,200):
        members=tuple(who((i*7)%count) for i in range(count))
        add(f"holders={count},unsorted",holders=members)
        add(f"ar={count},unsorted",ar=members)
    add("users=40",rows=tuple(row((i*11)%40,i+1) for i in range(40)))
    return out


def cases():
    """(label, form of the input, input bytes, state or None, tracker bytes by form)."""
    out=[]
    lines=[v.split("\t") for v in (HERE.parent/"RE-007-i3916-user-states-struct-115"/"vectors.tsv").read_text().splitlines()]
    states=st.states()
    require(len(lines)==len(states)==70,"vectors of the struct packet")
    for (label,state,_,_),line in zip(states,lines):
        require(line[0]==label,"label")
        plain,named=bytes.fromhex(line[2]),bytes.fromhex(line[3])
        require(named.startswith(PREFIX),"name of the field")
        tracker={False:bytes.fromhex(line[4]),True:bytes.fromhex(line[5])}
        # The struct packet lays a set and a tree in sorted order and a ring as given.
        rows,holders,flag,(shape,oi),kind,ar=state
        state=(rows,tuple(sorted(holders)),flag,(shape,tuple(sorted(oi)) if shape=="tree" else oi),kind,tuple(sorted(ar)))
        require(named[len(PREFIX):]==wire(state,True,tracker[True]) and plain==wire(state,False,tracker[False]),
                f"{label}: the vector is the state as given")
        out.append((label,"named",named[len(PREFIX):],state,tracker))
        out.append((label,"plain",plain,state,tracker))
    for label,state in extra():
        out.append((label,"named",wire(state,True),state,TRACKER))
    # One user row without names, where fields left out shift the ones after them.
    for label,fields in (("u",(4,0,0,0,0)),("n",(0,3,0,0,0)),("r",(0,0,0,0,5)),("S",(0,0,11,13,0)),
                         ("S.s",(0,0,11,0,0)),("u,n",(4,3,0,0,0)),("u,S",(4,0,11,13,0)),("u,r",(4,0,0,0,5)),
                         ("n,r",(0,3,0,0,5)),("n,S",(0,3,11,13,0)),("S,r",(0,0,11,13,5)),("u,n,S,r",(4,3,11,13,5))):
        u,n,scaled,raw,r=fields
        state=(((who(2),(u,n,QUIET[2],scaled,raw,r)),),)+st.EMPTY[1:]
        out.append(("row:"+label,"plain",wire(state,False),state,TRACKER))
    return out


def target(cpu,keys=KEYS,fill=POISON):
    lines=[]
    tally=dict(same=0,reordered=0,misread=0,rejected=0,again=0)
    for label,form,raw,state,tracker in cases():
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(raw,fill)
        want=normal(state)
        if isinstance(got,str):
            outcome,plain,named,shape="rejected: "+got,"-","-","-"
            tally["rejected"]+=1
            if form=="named":
                require(want is None and got=="duplicate key",f"{label}: {got}")
        else:
            plain,named,shape=got
            right=want is not None and plain==wire(want,False,tracker[False]) and named==PREFIX+wire(want,True,tracker[True])
            # With names every accepted input comes back as the model says.
            require(right or form=="plain",f"{label} {form}: bytes")
            same=(raw if form=="plain" else PREFIX+raw)==(plain if form=="plain" else named)
            if right:
                # A rewrite differs from its input only when the input was not in the kept order.
                require(same==(wire(state,True,tracker[True])==wire(want,True,tracker[True])),f"{label}: order")
            outcome="misread" if not right else "same" if same else "reordered"
            if right:
                # A ring up to 64 assets, a tree from 65; a set of up to 11 members is one leaf.
                oi,holders,ar=shape.split(",")
                require((oi!="oi=ring")==(len(want[3][1])>64),f"{label}: form of the open-interest map")
                for cell,members in ((holders,want[1]),(ar,want[5])):
                    height=cell.split("=")[1]
                    require((height=="-")==(not members) and (height=="0")==(0<len(members)<=11),f"{label}: {cell}")
            tally[outcome]+=1
            # A second pass over the rewrite changes nothing.
            cpu.begin()
            cpu.hasher=keys
            require(cpu.trip(named[len(PREFIX):],fill)==got,f"{label}: second pass")
            tally["again"]+=1
            plain,named=plain.hex(),named.hex()
        lines.append("\t".join([label,form,raw.hex(),outcome,shape,plain,named]))
    return lines,tally


# (address of the changed byte, original, replacement, change)
MUTATIONS=[
    (0x1929b54,0x90,0x97,"0x1929ae0: cmp al,0x90 -> 0x97: where a short list marker starts"),
    (0x27459bd,0x75,0x76,"0x27458f0: first byte of the name `user_to_` the key is compared with"),
    (0x28140ba,0x74,0x75,"0x2813f90: je -> jne: the branch to `duplicate key` for open interest"),
    (0x2dad5ce,0x40,0x41,"0x2dad540: cmp r15,64 -> 65: the largest open-interest map kept as a ring"),
    (0x1a39657,0x98,0x99,"0x1a391d0: sets -> setns after memcmp of two 20-byte members in the reader of a set"),
]
SAMPLE=(("empty","named"),("full","named"),("tracker","named"),("users,repeat","named"),("oi,repeat","named"),
        ("oi=64","named"),("oi=65","named"),("holders=12,unsorted","named"),("row:n","plain"))


def sample(image,patches=None,keys=KEYS,fill=POISON):
    cpu=Reader(image,patches)
    inputs={(label,form):raw for label,form,raw,_,_ in cases()}
    out=[]
    for key in SAMPLE:
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(inputs[key],fill)
        out.append(got if isinstance(got,str) else (got[0].hex(),got[1].hex(),got[2]))
    return out


def controls(image):
    before=sample(image)
    # The hasher keys and the two unread words of the record do not reach the bytes.
    require(sample(image,keys=OTHER_KEYS)==before,"other hasher keys")
    require(sample(image,fill=0)==before,"other fill of the record")
    records=[]
    for pc,old,new,note in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        try:
            after=sample(image,{pc:new})
            changed=[f"{label} {form}" for (label,form),a,b in zip(SAMPLE,before,after) if a!=b]
            outcome="changed: "+", ".join(changed) if changed else "same"
        except AttributeError:
            outcome="stopped: call of a function outside the listed ones"
        except ro.STOPS as stop:
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require(outcome!="same",f"mutation {pc:#x}: {outcome}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,outcome=outcome))
    return records


def rust():
    run=subprocess.run(["cargo","+1.95.0","run","--locked","--offline","--release","--quiet",
                        "--manifest-path",MODEL/"Cargo.toml","--target-dir",WORK/"user-states-round-trip-model",
                        "--",VECTORS],cwd=ROOT,capture_output=True,text=True)
    require(run.returncode==0,"model\n"+run.stdout[-4000:]+run.stderr[-4000:])
    return ["rust "+v for v in run.stdout.splitlines()]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    parser.add_argument("--target-only",action="store_true",help="skip the Rust comparison")
    args=parser.parse_args()
    image=p.load()
    require(image.exact_fde(READER[0])==READER,"reader")
    for entry,end in CALLEES.items():
        require(image.exact_fde(entry)==(entry,end),f"function {entry:#x}")
    start,end=image.exact_fde(WRITER)
    require(start==WRITER and start<STRUCT[0]<STRUCT[1]<end,"the window lies in the Clearinghouse writer")
    cpu=Reader(image)
    lines,tally=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in CALLEES),"every listed function entered")
    result=dict(sha256=TARGET,reader=[hex(v) for v in READER],
                reader_sha256=digest(blob(image,READER[0],READER[1]-READER[0])),
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
                writer=hex(WRITER),window=[hex(v) for v in STRUCT],
                inputs=len(lines),outcomes=tally,vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image))
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text_)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text_==RECORDS.read_text(),"record drift")
    print(f"node #115 {TARGET}")
    print(f"reader {READER[0]:#x}..{READER[1]:#x}, {len(CALLEES)} more functions entered while it runs ({result['callee_bytes']} bytes)")
    print(f"writer {WRITER:#x}, window {STRUCT[0]:#x}..{STRUCT[1]:#x}")
    named=[v.split("\t") for v in lines if v.split("\t")[1]=="named"]
    plain=[v.split("\t") for v in lines if v.split("\t")[1]=="plain"]
    count=lambda rows,word: sum(v[3].startswith(word) for v in rows)
    for name,rows in (("with names",named),("without names",plain)):
        print(f"{len(rows)} inputs {name}: {count(rows,'same')} come back byte for byte, {count(rows,'reordered')} "
              f"in the kept order, {count(rows,'misread')} as another state, {count(rows,'rejected')} rejected")
    for why in sorted({v[3] for v in named+plain if v[3].startswith("rejected")}):
        print(f"{sum(v[3]==why for v in named+plain)} {why}")
    print(f"{tally['again']} rewrites read again: each gives the same bytes and the same shape")
    print("control: other hasher keys, same bytes; other fill of record words +0 and +8, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: {row['outcome']}")
    if not args.target_only:
        for line in rust():
            print(line)
    print("ok")


if __name__=="__main__":
    main()
