"""RE-007 #3916. The MessagePack bytes node #115 writes for the positions of a `user_to_state` row.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
from itertools import product
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-007-i3916-perp-user-state-rmp-115"/"verify.py"
spec=importlib.util.spec_from_file_location("user_state",SOURCE)
us=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=us
spec.loader.exec_module(us)
ro,x,p,require,digest,blob,put=us.ro,us.x,us.p,us.require,us.digest,us.blob,us.put
unsigned,signed,text,struct=us.unsigned,us.signed,us.text,us.struct
ROOT,WORK,CH=us.ROOT,us.WORK,us.CH
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==us.TARGET,"node #115")
LIST,VALUE=us.LIST,us.VALUE
# Field `p` of a row: the struct writer, the list writer for the positions, the
# pair writer for one (key, position), the position writer, the leverage
# writer, and the step function of the tree walk.
MAP,SEQUENCE,PAIR,POSITION,LEVERAGE,NEXT=0x42065d0,0x4133590,0x41c3b90,0x448a480,0x4209d60,0x37c5ba0
SPANS={MAP:0x4206905,SEQUENCE:0x41338cf,PAIR:0x41c3dd3,POSITION:0x448aa2b,LEVERAGE:0x420a0cd,NEXT:0x37c5dc4}
# Entered besides those and the earlier packet's functions.
CALLEES=(0x41cfc10,)
M64=us.M64
TREE=1<<63
STRIDE,ROW,SLOTS=us.STRIDE,72,11
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
MODEL=HERE/"model"
CROSS20=("C",20,0)


# The model. A position is (key, size, leverage, table, (a, o, c), entry);
# leverage is ("C", n, ignored) or ("I", n, usd).
def leverage(value,named):
    kind,n,usd=value
    if kind=="C":
        return b"\x81"+text("C")+unsigned(n)
    return b"\x81"+text("I")+struct([("l",unsigned(n)),("u",signed(usd))],named)


def position(row,named):
    _,size,lev,table,funding,entry=row
    fields=[]
    if size:
        fields.append(("s",signed(size)))
    if lev[0]!="C" or lev[1]!=20:
        fields.append(("l",leverage(lev,named)))
    if table!=20:
        fields.append(("M",unsigned(table)))
    if any(funding):
        fields.append(("f",struct([(k,signed(v)) for k,v in zip("aoc",funding) if v],named)))
    if entry:
        fields.append(("e",unsigned(entry)))
    return struct(fields,named)


def written(kind,rows):
    """The order the rows are written in: ring order, or key order for a tree."""
    return sorted(rows) if kind=="tree" else list(rows)


def value(state,named):
    u,count,kind,rows,r=state
    fields=[]
    if u:
        fields.append(("u",signed(u)))
    inner=[]
    if rows:
        order=written(kind,rows)
        head=bytes([0x90|len(order)]) if len(order)<16 else b"\xdc"+len(order).to_bytes(2,"big")
        inner.append(("p",head+b"".join(b"\x92"+unsigned(row[0])+position(row,named) for row in order)))
    if count:
        inner.append(("n",unsigned(count)))
    if inner:
        fields.append(("p",struct(inner,named)))
    if r:
        fields.append(("r",unsigned(r)))
    return struct(fields,named)


class Positions(us.States):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|frozenset(SPANS)|frozenset(CALLEES)

    def element(self,at,row):
        """A position of 64 bytes: leverage tag and number, usd, size, funding, entry, table."""
        _,size,(kind,n,usd),table,funding,entry=row
        put(self.memory,at,(n<<32)|(kind=="I"),usd&M64,size&M64,*[v&M64 for v in funding],entry,table)

    def lay(self,state,head=0,spare=0,who=1):
        """One row of clearinghouse +0x60 with its positions as a ring or as a one-leaf tree."""
        m=self.memory
        u,count,kind,rows,r=state
        if kind=="tree":
            require(len(rows)<=SLOTS and head==0 and spare==0,"one leaf")
            # A tree without rows has no root.
            leaf=self.take(0x328) if rows else 0
            for i,row in enumerate(sorted(rows)):
                self.element(leaf+64*i,row)
                put(m,leaf+0x2c8+8*i,row[0])
            if rows:
                put(m,leaf+0x2c0,0)
                m.write(leaf+0x320,2,0)
                m.write(leaf+0x322,2,len(rows))
            words=(TREE,leaf,0,len(rows))
        else:
            size=len(rows)+spare
            require(head<max(size,1),"head")
            ring=self.take(ROW*max(size,1)) if size else 8
            for i,row in enumerate(rows):
                at=ring+ROW*((head+i)%size)
                put(m,at,row[0])
                self.element(at+8,row)
            words=(size,ring,head if rows else 0,len(rows))
        at=self.take(STRIDE)
        put(m,at,*words,count,0,8,0,0,u&M64,0,0,r)
        m.write(at+0x68,4,us.EPOCH)
        m.write(at+0x6c,8,0)
        m.write(at+0x74,4,0)
        put(m,at+0x78,0)
        m.put_bytes(at+us.KEY,us.address(who)+bytes(4))
        return at

    def write(self,state,named,head=0,spare=0):
        mark=(self.arena,dict(self.sizes))
        raw=self.call(VALUE,self.lay(state,head,spare),named)
        self.arena,self.sizes=mark
        return raw

    def through_list(self,states,named):
        """Such rows of users 1, 2, ... written by the list writer."""
        m=self.memory
        mark=(self.arena,dict(self.sizes))
        rows=[self.lay(state,who=i+1) for i,state in enumerate(states)]
        block=self.take(STRIDE*len(rows))
        for i,at in enumerate(rows):
            m.put_bytes(block+STRIDE*i,m.bytes_at(at,STRIDE))
        put(m,CH+0x60,len(rows),block,len(rows))
        raw=self.call(LIST,CH+0x60,named)
        self.arena,self.sizes=mark
        return raw


def pos(key,size=0,lev=CROSS20,table=1,funding=(0,0,0),entry=0):
    return (key,size,lev,table,tuple(funding),entry)


SIGNED=(1,127,128,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,-1,-32,-33,-128,-129,-32768,-32769,-(1<<31),-(1<<31)-1,-(1<<63))
UNSIGNED=(1,127,128,255,256,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,1<<63,M64)
WORDS=(1,2,19,21,127,128,255,256,65535,65536,(1<<32)-1)
# One value per field for the 32 ways of writing or leaving out s, l, M, f and e.
PRESENT=(-4,("I",3,-9),3,(5,-6,7),8)


def states():
    """(label, state, head, spare) in the order of vectors.tsv."""
    out=[]

    def one(label,row,count=1):
        out.append((label,(0,count,"ring",(row,),0),0,0))

    one("plain",pos(5))
    for v in (0,)+UNSIGNED:
        one(f"key={v}",pos(v))
    for v in SIGNED:
        one(f"s={v}",pos(5,size=v))
    for v in (0,)+WORDS:
        one(f"l=C{v}",pos(5,lev=("C",v,0)))
    one("l=C20,usd=7",pos(5,lev=("C",20,7)))
    for v in (0,20)+WORDS:
        one(f"l=I{v}",pos(5,lev=("I",v,0)))
    for v in SIGNED:
        one(f"l=I20,usd={v}",pos(5,lev=("I",20,v)))
    for v in (0,20)+WORDS:
        one(f"M={v}",pos(5,table=v))
    for i,name in enumerate("aoc"):
        for v in SIGNED:
            funding=[0,0,0]
            funding[i]=v
            one(f"f.{name}={v}",pos(5,funding=funding))
    one("f=1,2,3",pos(5,funding=(1,2,3)))
    for v in UNSIGNED:
        one(f"e={v}",pos(5,entry=v))
    for mask in product((0,1),repeat=5):
        size,lev,table,funding,entry=[v if on else quiet
                                      for v,on,quiet in zip(PRESENT,mask,(0,CROSS20,20,(0,0,0),0))]
        one("fields="+"".join(k for k,on in zip("slMfe",mask) if on),pos(5,size,lev,table,funding,entry))
    # The count word beside the positions, and both without the other.
    one("count=0",pos(5),count=0)
    one("count=65536",pos(5),count=65536)
    out.append(("no-positions,count=2",(0,2,"ring",(),0),0,0))
    out.append(("no-positions,count=0",(0,0,"ring",(),0),0,0))
    out.append(("empty-tree,count=2",(0,2,"tree",(),0),0,0))
    out.append(("empty-tree,count=0",(0,0,"tree",(),0),0,0))
    # Rings: rows in ring order whose keys are not in order, at several heads.
    for count in (2,3,15,16,17):
        rows=tuple(pos((7*i+3)%23+1,size=i+1,table=i%4+1) for i in range(count))
        out.append((f"ring={count}",(0,count,"ring",rows,0),0,0))
        out.append((f"ring={count},head={count+1},spare=3",(0,count,"ring",rows,0),count+1,3))
    rows=tuple(pos(k,size=-k) for k in (9,2,4))
    for head,spare in ((0,1),(1,1),(2,1),(3,1),(1,0),(2,0)):
        out.append((f"ring=3,head={head},spare={spare}",(0,3,"ring",rows,0),head,spare))
    # One-leaf trees: the same rows come out in key order.
    for count in (1,2,3,11):
        rows=tuple(pos((7*i+3)%23+1,size=i+1,table=i%4+1) for i in range(count))
        out.append((f"tree={count}",(0,count,"tree",rows,0),0,0))
    # With the fields before and after `p`.
    rows=(pos(9,size=-1,lev=("I",5,100)),pos(2,entry=77))
    out.append(("u,p,r ring",(-12,2,"ring",rows,34),0,0))
    out.append(("u,p,r tree",(-12,2,"tree",rows,34),0,0))
    return out


def cell(state,head,spare):
    u,count,kind,rows,r=state
    listed=";".join(",".join(map(str,(key,size,*lev,table,*funding,entry)))
                    for key,size,lev,table,funding,entry in rows) or "-"
    return f"{u}:{count}:{kind}:{head}:{spare}:{r}:{listed}"


def target(cpu):
    cpu.begin()
    lines=[]
    for label,state,head,spare in states():
        pair=[]
        for named in (False,True):
            raw=cpu.write(state,named,head,spare)
            require(raw==value(state,named),f"{label}: named {named}")
            pair.append(raw.hex())
        lines.append("\t".join([label,cell(state,head,spare),*pair]))
    return lines


def users(cpu):
    """The list writer on two users with positions: each value lies in the list as the model has it."""
    cpu.begin()
    picked=[state for label,state,_,_ in states() if label in ("u,p,r ring","tree=3","fields=slMfe")]
    require(len(picked)==3,"three rows")
    out=[]
    for named in (False,True):
        raw=cpu.through_list(picked,named)
        want=bytes([0x90|len(picked)])+b"".join(
            b"\x92"+text("0x"+us.address(i+1).hex())+value(state,named) for i,state in enumerate(picked))
        require(raw==want,f"list, named {named}")
        out.append(digest(raw))
    return out


# (address of the changed byte, original, replacement, change)
MUTATIONS=[
    (0x448a4a0,0x14,0x15,"0x448a480: xor eax,20 -> 21: the leverage number at which `l` is left out"),
    (0x448a4bb,0x14,0x15,"0x448a480: cmp r15,20 -> 21: the table at which `M` is not counted"),
    (0x448a608,0x14,0x15,"0x448a480: cmp r15d,20 -> 21: the table at which `M` is left out"),
    (0x420669c,0x85,0x84,"0x42065d0: jne -> je: the test that leaves out the list `p`"),
    (0x42066e2,0x75,0x74,"0x42065d0: jne -> je: the test that tells a tree from a ring"),
    (0x42067b5,0x74,0x75,"0x42065d0: je -> jne: the test that leaves out the count `n`"),
    (0x41335ad,0x75,0x74,"0x4133590: jne -> je: the test of the walk's first word"),
    (0x42066d3,0x70,0x71,"0x42065d0: name byte `p` -> `q`"),
    (0x42067e9,0x6e,0x6f,"0x42065d0: name byte `n` -> `o`"),
    (0x448a575,0x73,0x74,"0x448a480: name byte `s` -> `t`"),
    (0x448a5dd,0x6c,0x6d,"0x448a480: name byte `l` -> `m`"),
    (0x448a63d,0x4d,0x4e,"0x448a480: name byte `M` -> `N`"),
    (0x448a6b3,0x65,0x66,"0x448a480: name byte `e` -> `f`"),
    (0x448a749,0x66,0x67,"0x448a480: name byte `f` -> `g`"),
    (0x4209d81,0x01,0x02,"0x4209d60: cmp dword [rsi],1 -> 2: the tag that selects `I`"),
    (0x4209dcb,0x49,0x4a,"0x4209d60: name byte `I` -> `J`"),
    (0x4209ef3,0x43,0x44,"0x4209d60: name byte `C` -> `D`"),
    (0x4209e2a,0x6c,0x6d,"0x4209d60: name byte `l` -> `m`"),
    (0x4209e7d,0x75,0x76,"0x4209d60: name byte `u` -> `v`"),
]


def sample(image,patches=None):
    cpu=Positions(image,patches)
    cpu.begin()
    out=[]
    for label,state,head,spare in states():
        if label.startswith(("plain","fields=","l=C20","l=C21","l=I20","M=20","M=21","ring=3,","tree=3","no-positions","empty-tree","f=1")):
            out+=[cpu.write(state,named,head,spare).hex() for named in (False,True)]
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
                        "--manifest-path",MODEL/"Cargo.toml","--target-dir",WORK/"positions-model",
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
    cpu=Positions(image)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    lists=users(cpu)
    require(all(a in cpu.seen for a in (*SPANS,*CALLEES)),"every listed function entered")
    result=dict(sha256=TARGET,functions=spans,callees=[hex(a) for a in CALLEES],
                vectors=len(lines),vectors_sha256=digest(body.encode()),list_sha256=lists,steps=cpu.steps,
                mutations=controls(image))
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text_)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text_==RECORDS.read_text(),"record drift")
    print(f"node #115 {TARGET}")
    for entry,end in SPANS.items():
        print(f"function {entry:#x}..{end:#x}")
    print(f"{len(lines)} states, without and with names: the bytes of 0x3bea4b0 equal the model")
    print("3 users with positions through 0x416a630, without and with names: equal the model")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: {row['outcome']}")
    if not args.target_only:
        for line in rust():
            print(line)
    print("ok")


if __name__=="__main__":
    main()
