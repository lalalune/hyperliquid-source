"""RE-007 #3916. The MessagePack bytes node #115 writes for the six fields of `user_states`.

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


# The window of the Clearinghouse writer and its machine; the model of a user row.
fp=load("tracker_field","RE-010-i3919-open-order-tracker-field-115")
us=load("user_state","RE-007-i3916-perp-user-state-rmp-115")
rw,ro,x,p,require,digest,blob,put=fp.rw,fp.ro,fp.x,fp.p,fp.require,fp.digest,fp.blob,us.put
unsigned,signed,text=us.unsigned,us.signed,us.text
ROOT,WORK,CH=fp.ROOT,fp.WORK,fp.CH
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==fp.TARGET==us.TARGET,"node #115")
WRITER=fp.WRITER
# From the name test before `user_states` to the instruction after the result
# check of its sixth field.
STRUCT=fp.STRUCT
require(STRUCT==(0x448144e,0x44816d9),"window")
# The writers of the fields that the two earlier packets do not run: the
# address set and its tree step, the flag, the open-interest map with its list
# writer, pair writer and tree step, and the name stub of `ar`.
SET,SET_NEXT,FLAG,OI,OI_LIST,OI_PAIR,OI_NEXT,AR=(
    0x4152580,0x37c5980,0x4199740,0x3c6e260,0x418c070,0x41c02e0,0x37c3750,0x44f84f0)
SPANS={SET:0x4152834,SET_NEXT:0x37c5b96,FLAG:0x41997b0,OI:0x3c6e33a,OI_LIST:0x418c38f,OI_PAIR:0x41c04f8,
       OI_NEXT:0x37c3960,AR:0x44f85ad}
M64=us.M64
TREE=1<<63
SLOTS=11
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
MODEL=HERE/"model"
NAMES=("user_to_state","users_with_positions","check_all_users_for_liquidatables","asset_to_oi_szi",
       "open_order_tracker","ar")


# The model. A state is (rows of user_to_state, users with positions, flag,
# (form, open-interest rows), tracker bytes, ar); a set is a tuple of addresses.
def group(items):
    require(len(items)<1<<16,"list")
    return (bytes([0x90|len(items)]) if len(items)<16 else b"\xdc"+len(items).to_bytes(2,"big"))+b"".join(items)


def addresses(members):
    """A set of addresses. The leaf is laid in byte order: an assumption of the
    fixture, the writer only walks the slots."""
    return group([text("0x"+who.hex()) for who in sorted(members)])


def interest(form,rows):
    order=sorted(rows) if form=="tree" else rows
    return group([b"\x92"+unsigned(asset)+signed(size) for asset,size in order])


def model(state,named,tracker):
    rows,holders,flag,(form,oi),_,ar=state
    values=(us.listed(rows,named),addresses(holders),bytes([0xc2+flag]),interest(form,oi),tracker,addresses(ar))
    if not named:
        return b"\x96"+b"".join(values)
    # The tracker's bytes come from the field window, which starts at its name.
    return text("user_states")+b"\x86"+b"".join(
        (b"" if name=="open_order_tracker" else text(name))+value for name,value in zip(NAMES,values))


class UserStates(fp.Field):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        require(all(relative[slot] in us.CALLEES for slot in us.SLOTS),"slots hold listed callees")
        self.memory.statics.update({slot:relative[slot] for slot in us.SLOTS})
        self.real=self.real|frozenset(us.SPANS)|frozenset(us.CALLEES)|frozenset(SPANS)

    def members(self,at,members):
        """A set as a tree of one leaf: parent at +0, keys of 20 bytes from +8, length at +0xe6."""
        m=self.memory
        require(len(members)<=SLOTS,"one leaf")
        leaf=0
        if members:
            leaf=self.take(0xe8)
            put(m,leaf,0)
            for i,who in enumerate(sorted(members)):
                m.put_bytes(leaf+8+20*i,who)
            m.write(leaf+0xe4,2,0)
            m.write(leaf+0xe6,2,len(members))
        put(m,at,leaf,0,len(members))

    def interest(self,form,rows,head,spare):
        m=self.memory
        if form=="tree":
            require(len(rows)<=SLOTS and head==0 and spare==0,"one leaf")
            leaf=0
            if rows:
                # Parent at +0, assets from +8, sizes from +0x60, length at +0xba:
                # the step 0x37c3750 returns leaf+8*i+8 and leaf+8*i+0x60.
                leaf=self.take(0xc0)
                for i,(asset,size) in enumerate(sorted(rows)):
                    put(m,leaf+8+8*i,asset)
                    put(m,leaf+0x60+8*i,size&M64)
                put(m,leaf,0)
                m.write(leaf+0xb8,2,0)
                m.write(leaf+0xba,2,len(rows))
            put(m,CH+0xf0,TREE,leaf,0,len(rows))
        else:
            size=len(rows)+spare
            require(head<max(size,1),"head")
            ring=self.take(16*size) if size else 8
            for i,(asset,amount) in enumerate(rows):
                put(m,ring+16*((head+i)%size),asset,amount&M64)
            put(m,CH+0xf0,size,ring,head if rows else 0,len(rows))

    def lay(self,state,head=0,spare=0):
        """Everything but the tracker, which the rest calls of the earlier packets build."""
        rows,holders,flag,(form,oi),_,ar=state
        us.States.lay(self,list(rows))
        self.members(CH+0x110,holders)
        self.memory.write(CH+0x140,1,flag)
        self.interest(form,oi,head,spare)
        self.members(CH+0x128,ar)

    def write(self,state,named,head=0,spare=0):
        """The struct's bytes, and the tracker field's bytes run alone."""
        mark=(self.arena,dict(self.sizes))
        self.lay(state,head,spare)
        raw=self.window(STRUCT,named)
        tracker=self.field(named)
        self.arena,self.sizes=mark
        return raw,tracker


def who(i):
    return us.address(i)


QUIET=us.QUIET
SIGNED=(1,127,128,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,-1,-32,-33,-128,-129,-32768,-32769,-(1<<31),-(1<<31)-1,-(1<<63))
UNSIGNED=(0,1,127,128,255,256,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,1<<63,M64)
EMPTY=((),(),0,("ring",()),"-",())
ROWS=((who(5),(-7,0,QUIET[2],0,0,0)),(who(2),(0,3,QUIET[2],11,13,5)),(who(9),QUIET))
FULL=(ROWS,(who(4),who(1),who(3)),1,("ring",((7,-5),(2,9))),"-",(who(8),who(6)))


def spread(count):
    return tuple(((7*i+3)%23,(-1)**i*(i+1)) for i in range(count))


def states():
    """(label, state, head, spare); the fifth member of a state is `-` or `rested`."""
    out=[]

    def add(label,head=0,spare=0,**change):
        state=list(change.pop("base",EMPTY))
        for name,v in change.items():
            state[("rows","holders","flag","oi","tracker","ar").index(name)]=v
        out.append((label,tuple(state),head,spare))

    add("empty")
    add("flag",flag=1)
    add("rows",rows=ROWS)
    add("tracker",tracker="rested")
    add("full",base=FULL)
    add("full,tracker",base=FULL,tracker="rested")
    for count in (1,2,3,11):
        members=tuple(who(40-((7*i+5)%19)) for i in range(count))
        add(f"holders={count}",holders=members)
        add(f"ar={count}",ar=members)
    add("holders=ar",holders=(who(1),who(2)),ar=(who(1),who(2)))
    # A set whose first bytes order it otherwise than its index does.
    add("holders,bytes",holders=(bytes([255])+bytes(19),bytes(20),bytes(19)+bytes([1]),bytes([0,255])+bytes(18)))
    for v in UNSIGNED:
        add(f"oi.asset={v}",oi=("ring",((v,3),)))
    for v in (0,)+SIGNED:
        add(f"oi.size={v}",oi=("ring",((5,v),)))
    for count in (2,3,15,16,17):
        add(f"oi.ring={count}",oi=("ring",spread(count)))
        add(f"oi.ring={count},head={count+1},spare=3",count+1,3,oi=("ring",spread(count)))
    for head,spare in ((0,1),(1,1),(2,1),(3,1),(1,0),(2,0)):
        add(f"oi.ring=3,head={head},spare={spare}",head,spare,oi=("ring",spread(3)))
    add("oi.empty-tree",oi=("tree",()))
    for count in (1,2,3,11):
        add(f"oi.tree={count}",oi=("tree",spread(count)))
    add("full,tree",base=FULL,oi=("tree",FULL[3][1]))
    return out


def cell(state,head,spare):
    rows,holders,flag,(form,oi),tracker,ar=state
    listed=";".join(f"{a.hex()}:{u}:{n}:{l[0]}:{l[1]}:{l[2]}:{l[3]}:{s}:{raw}:{r}" for a,(u,n,l,s,raw,r) in rows) or "-"
    members=lambda v: ",".join(a.hex() for a in v) or "-"
    pairs=",".join(f"{a}:{b}" for a,b in oi) or "-"
    return "|".join([listed,members(holders),str(flag),form,str(head),str(spare),pairs,tracker,members(ar)])


def prepare(cpu,tracker):
    cpu.begin()
    if tracker=="rested":
        for op,user,asset in rw.WORDS_HISTORY:
            side,price,lots=ro.terms(asset)
            cpu.apply(op,user,asset,side,price,lots)


def target(cpu):
    lines=[]
    for kind in ("-","rested"):
        prepare(cpu,kind)
        for label,state,head,spare in states():
            if state[4]!=kind:
                continue
            pair=[]
            for named in (False,True):
                raw,tracker=cpu.write(state,named,head,spare)
                require((tracker in (fp.PLAIN+b"\x90",fp.NAMED+b"\x90"))==(kind=="-"),f"{label}: tracker")
                require(raw==model(state,named,tracker),f"{label}: named {named}")
                pair.append((raw.hex(),tracker.hex()))
            lines.append((label,"\t".join([label,cell(state,head,spare),pair[0][0],pair[1][0],pair[0][1],pair[1][1]])))
    order={label:i for i,(label,_,_,_) in enumerate(states())}
    return [line for _,line in sorted(lines,key=lambda v: order[v[0]])]


# (address of the changed byte, original, replacement, change)
MUTATIONS=[
    (0x44814ba,0x86,0x85,"map header of six fields 0x86 -> 0x85"),
    (0x44814d1,0x96,0x95,"list header of six fields 0x96 -> 0x95"),
    (0x44814f7,0xad,0xac,"length byte of the name `user_to_state` 0xad -> 0xac"),
    (0x4481558,0x14,0x13,"mov edx,20 -> 19: length of the name `users_with_positions`"),
    (0x4481571,0x10,0x28,"lea rdx,[r15+0x110] -> +0x128: which set is written second"),
    (0x4481591,0x40,0x41,"movzx ebp,byte [r15+0x140] -> +0x141: the flag"),
    (0x44815a4,0x21,0x20,"mov edx,33 -> 32: length of the name `check_all_users_for_liquidatables`"),
    (0x44815e5,0x0f,0x0e,"mov edx,15 -> 14: length of the name `asset_to_oi_szi`"),
    (0x44815fe,0xf0,0xa8,"lea rsi,[r15+0xf0] -> +0xa8: which field is written as the open-interest map"),
    (0x44816bd,0x28,0x10,"lea rdx,[r15+0x128] -> +0x110: which set is written last"),
    (0x41525af,0x74,0x75,"0x4152580: je -> jne: the test for a set without a root"),
    (0x44f8513,0xa2,0xa3,"0x44f84f0: length byte of the name `ar` 0xa2 -> 0xa3"),
    (0x44f8529,0x61,0x62,"0x44f84f0: name `ar` -> `br`"),
    (0x418c08d,0x75,0x74,"0x418c070: jne -> je: the test of the walk's first word"),
    (0x419975b,0xc2,0xc0,"0x4199740: or edi,0xc2 -> 0xc0: the byte a flag is written as"),
    (0x3c6e271,0x71,0x70,"0x3c6e260: jno -> jo: the test that tells a tree from a ring"),
    (0x41c031f,0x92,0x93,"0x41c02e0: pair header 0x92 -> 0x93"),
]


def sample(image,patches=None):
    cpu=UserStates(image,patches)
    prepare(cpu,"-")
    out=[]
    for label,state,head,spare in states():
        if label in ("empty","flag","full","holders=3","ar=2","oi.tree=3","full,tree"):
            out+=[cpu.write(state,named,head,spare)[0].hex() for named in (False,True)]
    return out


def controls(image):
    before=sample(image)
    records=[]
    for pc,old,new,note in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        try:
            outcome="changed" if sample(image,{pc:new})!=before else "same"
        except AttributeError:
            outcome="stopped: call of a function outside the listed ones"
        except ro.STOPS as stop:
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require(outcome!="same",f"mutation {pc:#x}: {outcome}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,outcome=outcome))
    return records


def rust():
    run=subprocess.run(["cargo","+1.95.0","run","--locked","--offline","--release","--quiet",
                        "--manifest-path",MODEL/"Cargo.toml","--target-dir",WORK/"user-states-model",
                        "--",VECTORS],cwd=ROOT,capture_output=True,text=True)
    require(run.returncode==0,"model\n"+run.stdout[-4000:]+run.stderr[-4000:])
    return ["rust "+v for v in run.stdout.splitlines()]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    parser.add_argument("--target-only",action="store_true",help="skip the Rust comparison")
    args=parser.parse_args()
    image=p.load()
    spans={}
    for entry,end in SPANS.items():
        require(image.exact_fde(entry)==(entry,end),f"function {entry:#x}")
        spans[hex(entry)]=dict(end=hex(end),sha256=digest(blob(image,entry,end-entry)))
    start,end=image.exact_fde(WRITER)
    require(start==WRITER and start<STRUCT[0]<STRUCT[1]<end,"the window lies in the Clearinghouse writer")
    cpu=UserStates(image)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in SPANS),"every listed function entered")
    result=dict(sha256=TARGET,writer=hex(WRITER),window=[hex(v) for v in STRUCT],functions=spans,
                vectors=len(lines),vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image))
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body, encoding="utf-8")
        RECORDS.write_text(text_, encoding="utf-8")
    else:
        require(body==VECTORS.read_text(encoding="utf-8"),"vector drift")
        require(text_==RECORDS.read_text(encoding="utf-8"),"record drift")
    print(f"node #115 {TARGET}")
    print(f"writer {WRITER:#x}, window {STRUCT[0]:#x}..{STRUCT[1]:#x}")
    for entry,end in SPANS.items():
        print(f"function {entry:#x}..{end:#x}")
    rested=sum("|rested|" in line for line in lines)
    print(f"{len(lines)} states ({rested} with resting orders in the tracker), without and with names: "
          "the struct's bytes equal the model")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: {row['outcome']}")
    if not args.target_only:
        for line in rust():
            print(line)
    print("ok")


if __name__=="__main__":
    main()
