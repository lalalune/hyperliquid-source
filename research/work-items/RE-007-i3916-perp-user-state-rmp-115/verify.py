"""RE-007 #3916. The MessagePack bytes node #115 writes for `user_states.user_to_state`.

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
SOURCE=HERE.parent/"RE-010-i3919-open-order-tracker-row-order-115"/"verify.py"
spec=importlib.util.spec_from_file_location("row_order",SOURCE)
ro=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ro
spec.loader.exec_module(ro)
x,p,require,digest,blob,put=ro.x,ro.p,ro.require,ro.digest,ro.blob,ro.put
ROOT,WORK,CH=ro.ROOT,ro.WORK,ro.CH
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ro.TARGET,"node #115")
# The list writer the Clearinghouse writer 0x4481380 calls with clearinghouse
# +0x60, the pair writer it calls per row, and the value writer.
LIST,PAIR,VALUE=0x416a630,0x41c1fc0,0x3bea4b0
SPANS={LIST:0x416a949,PAIR:0x41c2297,VALUE:0x3beabf5}
# Everything else these three enter on the vectors below.
CALLEES=(0x1628bc0,0x162a760,0x167e9d0,0x1680500,0x1686260,0x1688a20,0x1688c00,0x2eabb50,0x3675580,
         0x3d22800,0x3d24a20,0x3d4f9a0,0x3d50540,0x3d50f20,0x3d51450,0x3d51be0,0x3d51c70,0x3d51ea0,
         0x3d52270,0x3d52310,0x3d984d0,0x41258d0,0x41259e0,0x419a5c0,0x41acd70,0x41b0e20,0x41c6610,
         0x41ce910,0x41d4150,0x42065d0,0x43bd550,0x43bd910,0x45382b0,0x4538930)
# Relocation slots read on the way, all for the text of field `l`: the date
# and time formatters, the two entries of the string sink's table, and four
# formatting helpers. Each is checked to hold a listed callee.
SLOTS=(0x6482110,0x6482118,0x64df6f0,0x64dfa00,0x64e0270,0x64e02e0,0x64e1158,0x64e1160)
# The Clearinghouse writer and its call of the list writer.
OWNER,LEA,SITE=0x4481380,0x44814d9,0x4481537
OK=(1<<63)+4
STRIDE,KEY=0x98,0x80
EPOCH=0xf6401a
M64=(1<<64)-1
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
MODEL=HERE/"model"

# chrono's year flags by the weekday of 1 January (Monday is 0), for common
# and for leap years.
COMMON=(0o16,0o17,0o11,0o12,0o13,0o14,0o15)
LEAP=(0o06,0o07,0o01,0o02,0o03,0o04,0o05)


def leap(year):
    return year%4==0 and (year%100!=0 or year%400==0)


def first_weekday(year):
    """Weekday of 1 January in the proleptic Gregorian calendar, Monday is 0."""
    y=year-1
    return (y*365+y//4-y//100+y//400)%7


def date_word(year,ordinal):
    """The i32 chrono keeps for a date: year, day of the year, year flags."""
    flags=(LEAP if leap(year) else COMMON)[first_weekday(year)]
    return (year<<13|ordinal<<4|flags)&0xffffffff


def stamp(year,ordinal,seconds,fraction):
    """What chrono prints for a date and time, written here from its rules."""
    days=[31,29 if leap(year) else 28,31,30,31,30,31,31,30,31,30,31]
    month,day=1,ordinal
    for size in days:
        if day<=size:
            break
        day-=size
        month+=1
    head=f"{year:04}" if 0<=year<=9999 else f"{year:+05}"
    second=seconds%60+(fraction>=10**9)
    nano=fraction%10**9
    tail="" if nano==0 else f".{nano//10**6:03}" if nano%10**6==0 else f".{nano//1000:06}" if nano%1000==0 else f".{nano:09}"
    return f"{head}-{month:02}-{day:02}T{seconds//3600:02}:{seconds//60%60:02}:{second:02}{tail}"


# The model: MessagePack as rmp writes it.
def unsigned(v):
    for limit,head,size in ((1<<7,b"",1),(1<<8,b"\xcc",1),(1<<16,b"\xcd",2),(1<<32,b"\xce",4),(1<<64,b"\xcf",8)):
        if v<limit:
            return head+v.to_bytes(size,"big")
    raise ValueError(v)


def signed(v):
    if v>=0:
        return unsigned(v)
    for limit,head,size in ((32,b"",1),(1<<7,b"\xd0",1),(1<<15,b"\xd1",2),(1<<31,b"\xd2",4),(1<<63,b"\xd3",8)):
        if -v<=limit:
            return head+(v&((1<<8*size)-1)).to_bytes(size,"big")
    raise ValueError(v)


def text(s):
    raw=s.encode()
    return (bytes([0xa0|len(raw)]) if len(raw)<32 else bytes([0xd9,len(raw)]))+raw


def struct(fields,named):
    """A struct of the fields that are written: a map with names, a list without."""
    require(len(fields)<16,"short struct")
    return bytes([(0x80 if named else 0x90)|len(fields)])+b"".join(
        (text(name) if named else b"")+value for name,value in fields)


def value(state,named):
    u,n,l,s,raw,r=state
    fields=[]
    if u:
        fields.append(("u",signed(u)))
    if n:
        fields.append(("p",struct([("n",unsigned(n))],named)))
    if l!=(1970,1,0,0):
        fields.append(("l",text(stamp(*l))))
    if s or raw:
        fields.append(("S",struct([(k,unsigned(v)) for k,v in (("s",s),("r",raw)) if v],named)))
    if r:
        fields.append(("r",unsigned(r)))
    return struct(fields,named)


def listed(rows,named):
    require(len(rows)<1<<16,"list")
    head=bytes([0x90|len(rows)]) if len(rows)<16 else b"\xdc"+len(rows).to_bytes(2,"big")
    return head+b"".join(b"\x92"+text("0x"+who.hex())+value(state,named) for who,state in rows)


class States(ro.Order):
    """The row-order harness's machine and allocator model, entered at the writers here."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        require(all(relative[slot] in CALLEES for slot in SLOTS),"slots hold listed callees")
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        self.real=frozenset(SPANS)|frozenset(CALLEES)

    def lay(self,rows):
        """Rows of 0x98 bytes as clearinghouse +0x60 lists them: value at +0, address at +0x80."""
        m=self.memory
        at=self.take(STRIDE*max(len(rows),1))
        for i,(who,(u,n,l,s,raw,r)) in enumerate(rows):
            row=at+STRIDE*i
            # +0 positions (none) and their count word, +0x28 daily volumes (none).
            put(m,row,0,8,0,0,n,0,8,0,0,u&M64,s,raw,r)
            m.write(row+0x68,4,date_word(l[0],l[1]))
            m.write(row+0x6c,4,l[2])
            m.write(row+0x70,4,l[3])
            m.write(row+0x74,4,0)
            put(m,row+0x78,0)
            m.put_bytes(row+KEY,who+bytes(4))
        put(m,CH+0x60,len(rows),at,len(rows))
        return at

    def call(self,entry,subject,named):
        m=self.memory
        marks=(self.arena,dict(self.sizes))
        buffer,writer,out=self.take(ro.BUFFER),self.take(64),self.take(64)
        held=dict(self.sizes)
        put(m,writer,ro.BUFFER,buffer,0,0)
        # Byte +0x1b selects names for struct fields.
        m.write(writer+0x1b,1,int(named))
        if entry==LIST:
            self.run(LIST,{x.RDI:out,x.RSI:writer,x.RDX:subject})
        else:
            self.run(VALUE,{x.RDI:out,x.RSI:subject,x.RDX:writer})
        require(m.read(out,8)==OK,"the writer returned Ok")
        require(m.read(writer,8)==ro.BUFFER and m.read(writer+8,8)==buffer,"the output buffer never grows")
        require(self.sizes==held,"every block the call took was given back")
        raw=m.bytes_at(buffer,m.read(writer+0x10,8))
        self.arena,self.sizes=marks
        return raw

    def write(self,rows,named=False):
        """Lay the rows, run the list writer, and check each value against the value writer alone."""
        mark=(self.arena,dict(self.sizes))
        at=self.lay(rows)
        raw=self.call(LIST,CH+0x60,named)
        alone=[self.call(VALUE,at+STRIDE*i,named) for i in range(len(rows))]
        self.arena,self.sizes=mark
        return raw,alone


def address(i):
    return bytes((11*i+3*j+1)&255 for j in range(20))


QUIET=(0,0,(1970,1,0,0),0,0,0)
SIGNED=(1,127,128,255,256,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,-1,-32,-33,-128,-129,-32768,-32769,
        -(1<<31),-(1<<31)-1,-(1<<63))
UNSIGNED=(1,127,128,255,256,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,1<<63,M64)
TIMES=(
    (1970,1,0,1),(1970,1,0,1000),(1970,1,0,10**6),(1970,1,0,999_999_999),(1970,1,0,123_000_000),
    (1970,1,0,123_456_000),(1970,1,1,0),(1970,1,59,0),(1970,1,60,0),(1970,1,3599,0),(1970,1,3600,0),
    (1970,1,86399,0),(1970,1,86399,10**9),(1970,1,86399,1_999_999_999),(1970,2,0,0),(1970,31,0,0),
    (1970,32,0,0),(1970,59,0,0),(1970,60,0,0),(1970,365,0,0),(1969,365,86399,999_999_999),
    (1972,60,0,0),(1972,61,0,0),(1972,366,0,0),(1900,60,0,0),(2000,60,0,0),(2000,366,0,0),
    (2026,358,49000,5_000_000),(1,1,0,0),(0,1,0,0),(0,366,0,0),(-1,1,0,0),(-1,365,0,0),(999,1,0,0),
    (9999,365,86399,0),(10000,1,0,0),(-9999,1,0,0),(-10000,1,0,0),(262142,365,0,0),(-262143,1,0,0),
)
# One value per field for the 32 ways of writing or leaving out u, p, l, S and r.
PRESENT=(-7,3,(2026,358,49000,0),(11,13),5)


def states():
    """(label, [(address, state)]) in the order of vectors.tsv."""
    one=address(1)
    out=[("quiet",[(one,QUIET)])]
    for v in SIGNED:
        out.append((f"u={v}",[(one,(v,0,QUIET[2],0,0,0))]))
    for name,slot in (("p.n",1),("S.s",3),("S.r",4),("r",5)):
        for v in UNSIGNED:
            state=list(QUIET)
            state[slot]=v
            out.append((f"{name}={v}",[(one,tuple(state))]))
    out.append(("S=1,2",[(one,(0,0,QUIET[2],1,2,0))]))
    for l in TIMES:
        out.append(("l="+"/".join(map(str,l)),[(one,(0,0,l,0,0,0))]))
    for mask in product((0,1),repeat=5):
        u,n,l,(s,raw),r=[v if on else quiet for v,on,quiet in zip(PRESENT,mask,(0,0,QUIET[2],(0,0),0))]
        out.append(("fields="+"".join(k for k,on in zip("uplSr",mask) if on),[(one,(u,n,l,s,raw,r))]))
    # Lists: no users, then 2, 3, 15, 16 and 17 users whose addresses are not in order.
    out.append(("users=0",[]))
    for count in (2,3,15,16,17):
        rows=[]
        for i in range(count):
            k=(7*i+5)%19
            rows.append((address(40-k),(k-9,0,QUIET[2],0,k%3,k if i%2 else 0)))
        out.append((f"users={count}",rows))
    return out


def target(cpu):
    cpu.begin()
    lines=[]
    for label,rows in states():
        pair=[]
        for named in (False,True):
            raw,alone=cpu.write(rows,named)
            require(alone==[value(state,named) for _,state in rows],f"{label}: value, named {named}")
            require(raw==listed(rows,named),f"{label}: list, named {named}")
            pair.append(raw.hex())
        cells=[";".join(f"{who.hex()}:{u}:{n}:{l[0]}:{l[1]}:{l[2]}:{l[3]}:{s}:{raw}:{r}"
                        for who,(u,n,l,s,raw,r) in rows) or "-"]
        lines.append("\t".join([label,*cells,*pair]))
    return lines


def collisions(lines):
    """Different states with the same bytes when names are left out."""
    seen={}
    for line in lines:
        label,_,plain,named=line.split("\t")
        seen.setdefault(plain,[]).append((label,named))
    groups=[group for group in seen.values() if len({named for _,named in group})>1]
    require(all(len({named for _,named in group})==len(group) for group in groups),
            "with names, the rows of a group all differ")
    return sorted(sorted(label for label,_ in group) for group in groups)


def caller(image):
    """Where the Clearinghouse writer 0x4481380 calls the list writer, and with what."""
    start,end=image.exact_fde(OWNER)
    require(start==OWNER and start<LEA<SITE<end,"the call lies in the Clearinghouse writer")
    rows=x.decode_range(image,LEA,SITE+5)
    require(rows[0].op=="lea" and rows[0].a==("r",x.RDX) and rows[0].b==("m",x.R15,None,1,0x60,False),
            "lea rdx,[r15+0x60]")
    require(rows[-1].op=="call" and rows[-1].target==LIST and rows[-1].va==SITE,"call of the list writer")
    require(all(row.a!=("r",x.RDX) for row in rows[1:-1]),"rdx is kept up to the call")
    # The name the writer puts before the call when names are on: two eight-byte
    # immediates stored at +0 and +5 of the 13 bytes.
    words=[row.b[1] for row in rows if row.op=="mov" and row.a==("r",x.RCX) and row.b[0]=="i"]
    require(len(words)==2,"two name words")
    name=(words[1].to_bytes(8,"little")[:5]+words[0].to_bytes(8,"little")).decode()
    require(name=="user_to_state","name")
    sites=[row.va for row in x.decode_range(image,start,end) if row.op=="call" and row.target==LIST]
    require(sites==[SITE],"the only call of the list writer in 0x4481380")
    return dict(function=hex(OWNER),lea=hex(LEA),call=hex(SITE),argument="clearinghouse +0x60",name=name)


# (address of the changed byte, original, replacement, change)
MUTATIONS=[
    (0x3bea54a,0x1a,0x1b,"mov edx,0xf6401a -> 0xf6401b: the date `l` is compared with"),
    (0x3bea5dc,0x74,0x75,"je -> jne: the test that leaves out `u`"),
    (0x3bea610,0x75,0x76,"name byte `u` -> `v`"),
    (0x3bea6b2,0x70,0x71,"name byte `p` -> `q`"),
    (0x3bea894,0x6c,0x6d,"name byte `l` -> `m`"),
    (0x3bea8c3,0x74,0x75,"je -> jne: the test that leaves out `S`"),
    (0x3bea8fb,0x53,0x54,"name byte `S` -> `T`"),
    (0x3bea956,0x72,0x73,"name byte `r` -> `s`"),
    (0x3bea59e,0x74,0x75,"je -> jne: map or list header of the value"),
    (0x3bea67e,0x75,0x74,"jne -> je: the test that leaves out `p`"),
    (0x3bea6ff,0x85,0x84,"jne -> je: the test that leaves out `D`"),
    (0x3bea85b,0x75,0x74,"jne -> je: the test that leaves out `l`"),
    (0x3bea922,0x74,0x75,"je -> jne: the test that leaves out `r`"),
]


def sample(image,patches=None):
    cpu=States(image,patches)
    cpu.begin()
    out=[]
    for label,rows in states():
        if label.startswith(("quiet","fields=","users=3")):
            out+=[cpu.write(rows,named)[0].hex() for named in (False,True)]
    return out


def controls(image):
    before=sample(image)
    records=[]
    for pc,old,new,note in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        try:
            outcome="changed" if sample(image,{pc:new})!=before else "same"
        except AttributeError:
            # The harness has no table of stand-ins: a call outside `real` ends the run.
            outcome="stopped: call of a function outside the listed ones"
        except ro.STOPS as stop:
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require(outcome!="same",f"mutation {pc:#x}: {outcome}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,outcome=outcome))
    return records


def rust():
    run=subprocess.run(["cargo","+1.95.0","run","--locked","--offline","--release","--quiet",
                        "--manifest-path",MODEL/"Cargo.toml","--target-dir",WORK/"user-state-model",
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
    cpu=States(image)
    lines=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in (*SPANS,*CALLEES)),"every listed function entered")
    relative=image.relative()
    result=dict(sha256=TARGET,caller=caller(image),functions=spans,callees=[hex(a) for a in sorted(CALLEES)],
                slots={hex(a):hex(relative[a]) for a in SLOTS},
                vectors=len(lines),vectors_sha256=digest(body.encode()),steps=cpu.steps,
                same_bytes_without_names=collisions(lines),mutations=controls(image))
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
    site=result["caller"]
    print(f"{site['function']} calls {LIST:#x} once, at {site['call']}, with {site['argument']} "
          f"({site['lea']}) after the name `{site['name']}`")
    print(f"{len(lines)} states, without and with names: list bytes and each value's bytes equal the model")
    print(f"{len(result['same_bytes_without_names'])} groups of different states with the same bytes without names")
    for group in result["same_bytes_without_names"][:2]+result["same_bytes_without_names"][-1:]:
        print("same bytes, for one: "+" | ".join(group))
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: {row['outcome']}")
    if not args.target_only:
        for line in rust():
            print(line)
    print("ok")


if __name__=="__main__":
    main()
