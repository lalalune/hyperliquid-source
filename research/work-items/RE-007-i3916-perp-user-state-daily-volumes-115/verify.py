"""RE-007 #3916. The MessagePack bytes node #115 writes for the daily volumes of a `user_to_state` row.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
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
# Field `D` of a row: the list writer, the pair writer for one (date, volumes),
# the date writer, the volumes writer, and the step function of the tree walk.
SEQUENCE,PAIR,DATE,VOLUMES,NEXT=0x414df50,0x41c29e0,0x41b0be0,0x3674bc0,0x37c4c80
SPANS={SEQUENCE:0x414e28f,PAIR:0x41c2c2f,DATE:0x41b0cfe,VOLUMES:0x3674d9d,NEXT:0x37c4ea4}
# Entered besides those and the earlier packet's functions.
CALLEES=(0x41cffb0,)
M64=us.M64
TREE=1<<63
STRIDE,ROW,SLOTS=us.STRIDE,24,11
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
MODEL=HERE/"model"


# The model. A day is (year, day of the year, a, c).
def day(row,named):
    year,ordinal,a,c=row
    date=us.stamp(year,ordinal,0,0).split("T")[0]
    return b"\x92"+text(date)+struct([(k,unsigned(v)) for k,v in (("a",a),("c",c)) if v],named)


def word(row):
    """The date word as a signed 32-bit number. The leaf is laid in this order: an
    assumption of the fixture, the writer only walks the slots."""
    raw=us.date_word(row[0],row[1])
    return raw-(1<<32) if raw>>31 else raw


def written(kind,rows):
    """The order the rows are written in: ring order, or the slot order of the leaf."""
    return sorted(rows,key=word) if kind=="tree" else list(rows)


def value(state,named):
    u,kind,rows,r=state
    fields=[]
    if u:
        fields.append(("u",signed(u)))
    if rows:
        order=written(kind,rows)
        head=bytes([0x90|len(order)]) if len(order)<16 else b"\xdc"+len(order).to_bytes(2,"big")
        fields.append(("D",head+b"".join(day(row,named) for row in order)))
    if r:
        fields.append(("r",unsigned(r)))
    return struct(fields,named)


class Days(us.States):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|frozenset(SPANS)|frozenset(CALLEES)

    def lay(self,state,head=0,spare=0,who=1):
        """One row of clearinghouse +0x60 with its daily volumes as a ring or as a one-leaf tree."""
        m=self.memory
        u,kind,rows,r=state
        if kind=="tree":
            require(len(rows)<=SLOTS and head==0 and spare==0,"one leaf")
            # A tree without rows has no root.
            leaf=self.take(0xe8) if rows else 0
            for i,row in enumerate(sorted(rows,key=word)):
                put(m,leaf+16*i,row[2],row[3])
                m.write(leaf+0xb8+4*i,4,us.date_word(row[0],row[1]))
            if rows:
                put(m,leaf+0xb0,0)
                m.write(leaf+0xe4,2,0)
                m.write(leaf+0xe6,2,len(rows))
            words=(TREE,leaf,0,len(rows))
        else:
            size=len(rows)+spare
            require(head<max(size,1),"head")
            ring=self.take(ROW*size) if size else 8
            for i,row in enumerate(rows):
                # The date word fills four bytes; the four beside it are not read.
                put(m,ring+ROW*((head+i)%size),us.date_word(row[0],row[1])|0xa5a5a5a5<<32,row[2],row[3])
            words=(size,ring,head if rows else 0,len(rows))
        at=self.take(STRIDE)
        put(m,at,0,8,0,0,0,*words,u&M64,0,0,r)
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


UNSIGNED=(1,127,128,255,256,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,1<<63,M64)
DATES=((1970,1),(1970,2),(1970,59),(1970,60),(1970,365),(1969,365),(1972,60),(1972,366),(1900,60),
       (2000,60),(2026,358),(1,1),(0,1),(0,366),(-1,1),(9999,365),(10000,1),(-9999,1),(-10000,1),
       (262142,365),(-262143,1))


def spread(count):
    """`count` days of 2026 and 2025 that are not in date order."""
    return tuple((2026-i%2,(37*i+11)%300+1,i+1,(i*5)%7) for i in range(count))


def states():
    """(label, state, head, spare) in the order of vectors.tsv."""
    out=[]

    def one(label,row):
        out.append((label,(0,"ring",(row,),0),0,0))

    one("no-volumes",(2026,358,0,0))
    for year,ordinal in DATES:
        one(f"date={year}/{ordinal}",(year,ordinal,3,4))
    for v in UNSIGNED:
        one(f"a={v}",(2026,358,v,0))
    for v in UNSIGNED:
        one(f"c={v}",(2026,358,0,v))
    one("a=1,c=2",(2026,358,1,2))
    out.append(("no-days",(0,"ring",(),0),0,0))
    out.append(("empty-tree",(0,"tree",(),0),0,0))
    # Rings: rows in ring order whose dates are not in order, at several heads.
    for count in (2,3,15,16,17):
        out.append((f"ring={count}",(0,"ring",spread(count),0),0,0))
        out.append((f"ring={count},head={count+1},spare=3",(0,"ring",spread(count),0),count+1,3))
    for head,spare in ((0,1),(1,1),(2,1),(3,1),(1,0),(2,0)):
        out.append((f"ring=3,head={head},spare={spare}",(0,"ring",spread(3),0),head,spare))
    # One-leaf trees: the same rows come out in date order.
    for count in (1,2,3,11):
        out.append((f"tree={count}",(0,"tree",spread(count),0),0,0))
    # Dates before year 0 in a tree, laid in the order of the signed date word.
    out.append(("tree,years=-1,0,1",(0,"tree",((1,1,1,0),(-1,1,2,0),(0,1,3,0)),0),0,0))
    # With the fields before and after `D`.
    out.append(("u,D,r ring",(-12,"ring",spread(2),34),0,0))
    out.append(("u,D,r tree",(-12,"tree",spread(2),34),0,0))
    return out


def cell(state,head,spare):
    u,kind,rows,r=state
    listed=";".join(",".join(map(str,row)) for row in rows) or "-"
    return f"{u}:{kind}:{head}:{spare}:{r}:{listed}"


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
    """The list writer on three users with daily volumes: each value lies in the list as the model has it."""
    cpu.begin()
    picked=[state for label,state,_,_ in states() if label in ("u,D,r ring","tree=3","a=1,c=2")]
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
    (0x3bea6ff,0x85,0x84,"0x3bea4b0: jne -> je: the test that leaves out `D`"),
    (0x3bea736,0x44,0x45,"0x3bea4b0: name byte `D` -> `E`"),
    (0x3bea749,0x75,0x74,"0x3bea4b0: jne -> je: the test that tells a tree from a ring"),
    (0x3bea7cc,0x77,0x76,"0x3bea4b0: ja -> jbe: the test that a ring wraps"),
    (0x3bea7e6,0x49,0x89,"0x3bea4b0: lea rcx,[rcx+rcx*2] -> [rcx+rcx*4]: the 24-byte step to the ring's head"),
    (0x414df6d,0x75,0x74,"0x414df50: jne -> je: the test of the walk's first word"),
    (0x41c2a1f,0x92,0x93,"0x41c29e0: pair header 0x92 -> 0x93"),
    (0x3674c30,0x74,0x75,"0x3674bc0: je -> jne: the test that leaves out `a`"),
    (0x3674c64,0x61,0x62,"0x3674bc0: name byte `a` -> `b`"),
    (0x3674c87,0x74,0x75,"0x3674bc0: je -> jne: the test that leaves out `c`"),
    (0x3674cbb,0x63,0x64,"0x3674bc0: name byte `c` -> `d`"),
]


def sample(image,patches=None):
    cpu=Days(image,patches)
    cpu.begin()
    out=[]
    for label,state,head,spare in states():
        if label.startswith(("no-","empty-tree","a=1","c=1","ring=3,","tree=3","u,D,r")):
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
                        "--manifest-path",MODEL/"Cargo.toml","--target-dir",WORK/"daily-volumes-model",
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
    cpu=Days(image)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    lists=users(cpu)
    require(all(a in cpu.seen for a in (*SPANS,*CALLEES)),"every listed function entered")
    result=dict(sha256=TARGET,functions=spans,callees=[hex(a) for a in CALLEES],
                vectors=len(lines),vectors_sha256=digest(body.encode()),list_sha256=lists,steps=cpu.steps,
                mutations=controls(image))
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body, encoding="utf-8")
        RECORDS.write_text(text_, encoding="utf-8")
    else:
        require(body==VECTORS.read_text(encoding="utf-8"),"vector drift")
        require(text_==RECORDS.read_text(encoding="utf-8"),"record drift")
    print(f"node #115 {TARGET}")
    for entry,end in SPANS.items():
        print(f"function {entry:#x}..{end:#x}")
    print(f"{len(lines)} states, without and with names: the bytes of 0x3bea4b0 equal the model")
    print("3 users with daily volumes through 0x416a630, without and with names: equal the model")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: {row['outcome']}")
    if not args.target_only:
        for line in rust():
            print(line)
    print("ok")


if __name__=="__main__":
    main()
