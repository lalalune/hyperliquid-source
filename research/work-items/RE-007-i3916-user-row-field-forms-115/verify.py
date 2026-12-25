"""RE-007 #3916. What node #115's MessagePack reader of `UserStates` takes for each number of a user row.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent


def load(name,packet):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/packet/"verify.py")
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


ur=load("user_row_round_trip","RE-007-i3916-user-row-round-trip-115")
rt,us,ro,x,p,require,digest,blob=ur.rt,ur.us,ur.ro,ur.x,ur.p,ur.require,ur.digest,ur.blob
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ur.TARGET,"node #115")
READER=rt.READER
LIST=us.LIST
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
# Functions entered on these inputs that the earlier packets do not list, with their ends.
CALLEES={
    0x141e7e0:0x141e8e7,0x14a9620:0x14a96ba,0x1513c80:0x1513cee,0x15140f0:0x1514159,0x1529cc0:0x1529cd9,
    0x15ebb90:0x15ebba0,0x167fa70:0x167fe99,0x1689590:0x16896a6,0x16896b0:0x16896e2,0x1689750:0x1689afe,
    0x17fbba0:0x17fbc24,0x18bf220:0x18bf28b,0x2396190:0x23961f9,0x2398010:0x2398083,0x2420340:0x24203cd,
    0x24a7c50:0x24a7c63,0x251d0f0:0x251d159,0x251f110:0x251f183,0x25cdb80:0x25cdd08,0x25ebbb0:0x25ebc3d,
    0x2cf50f0:0x2cf5159,0x2cf8200:0x2cf8273,0x2d114a0:0x2d11628,0x2d4a440:0x2d4a4cd,0x3046410:0x30464b8,
    0x37d0060:0x37d00ce,0x37d3a50:0x37d3abe,0x37d7cf0:0x37d7d5e,0x37da3b0:0x37da419,0x37dff90:0x37dfff9,
    0x37e29b0:0x37e2a19,0x38db820:0x38db839,0x38db960:0x38db979,0x41d7ef0:0x41d7f5e,0x41d84e0:0x41d854e,
    0x41d8c30:0x41d8c9e,0x41d9b70:0x41d9bd9,0x41daf70:0x41dafd9,0x41db3f0:0x41db459,0x41fb020:0x41fb065,
    0x41fbbc0:0x41fbc05,0x41fcff0:0x41fd035,0x4229280:0x422930d,0x4229540:0x42295cd,0x4229970:0x42299fd,
    0x46dd7f0:0x46dd803,0x5c4f100:0x5c4f113,0x5c4f120:0x5c4f136,0x5c4f1a0:0x5c4f329,
}
# Relocation slots read on these inputs that the earlier packets do not list.
SLOTS=(
    0x63f3d70,0x63f84e0,0x63fc8c0,0x641f9a0,0x642e3f0,0x6431d88,0x6432c08,0x6432c18,0x6432c28,
    0x6432c38,0x644f890,0x6462598,0x64625d8,0x646b108,0x646d1e8,0x6482ad0,0x6482d50,0x6483390,
    0x64df700,0x64df720,0x64dfee0,0x64e0418,0x64e0bc8)


class Forms(ur.Rows):
    """The machine of user-row-round-trip, with the reader's marker error read out."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})

    def read(self,raw,fill=rt.POISON):
        m=self.memory
        source,record,out=self.take(len(raw)+16),self.take(0x40),self.take(rt.SIZE+0x18)
        m.put_bytes(source,raw)
        rt.put(m,record,fill,fill,source,len(raw))
        m.write(record+0x20,2,1)
        m.write(record+0x22,2,rt.DEPTH)
        self.run(READER[0],{x.RDI:out,x.RSI:record})
        require(m.read(record,8)==fill and m.read(record+8,8)==fill,"record words +0 and +8 are not written")
        if m.read(out,8)!=rt.ERR:
            require(m.read(record+0x18,8)==0,"input used up")
            return out,None
        kind=m.read(out+8,1)
        if kind==6:
            return None,m.bytes_at(m.read(out+0x18,8),m.read(out+0x20,8)).decode()
        # Kind 2 holds the marker it met: its first byte at +9 and, for the
        # short forms of list, text and struct, the length at +10.
        require(kind==2,f"error kind {kind}")
        mark=m.read(out+9,1)
        return None,f"marker {mark:#04x}"+(f" {m.read(out+10,1)}" if mark in (0x80,0x90,0xa0) else "")


class Raw(bytes):
    """Bytes put into the input as they are."""


def pack(v):
    if isinstance(v,Raw):
        return bytes(v)
    if v is None:
        return b"\xc0"
    if isinstance(v,float):
        return b"\xcb"+struct.pack(">d",v)
    if isinstance(v,(bool,int,str)):
        return ur.encode(v)
    if isinstance(v,list):
        return rt.group([pack(item) for item in v])
    require(len(v)<16,"struct")
    return bytes([0x80+len(v)])+b"".join(pack(k)+pack(item) for k,item in v)


USER="0x"+rt.who(1).hex()
# In the writer's order.
POSITION=(("s",-4),("l",(("I",(("l",3),("u",-9))),)),("M",2),("f",(("a",5),("o",-6),("c",7))),("e",8))
ROW=(("u",-7),("p",(("p",[[5,POSITION]]),("n",1))),("D",[["2026-12-24",(("a",3),("c",4))]]),
     ("l","2026-12-24T13:36:40"),("S",(("s",11),("r",13))),("r",5))
CROSS=tuple((name,(("C",3),)) if name=="l" else (name,v) for name,v in POSITION)
ROW_CROSS=tuple((name,(("p",[[5,CROSS]]),("n",1))) if name=="p" else (name,v) for name,v in ROW)


def sub(tree,path,value):
    """`tree` with the item at `path` replaced."""
    if not path:
        return value
    head=path[0]
    if isinstance(tree,tuple):
        require(any(name==head for name,_ in tree),f"field {head}")
        return tuple((name,sub(v,path[1:],value) if name==head else v) for name,v in tree)
    out=list(tree)
    out[head]=sub(out[head],path[1:],value)
    return out


def drop(tree,path):
    """`tree` without the named field at `path`."""
    if len(path)==1:
        return tuple((name,v) for name,v in tree if name!=path[0])
    if isinstance(tree,tuple):
        return tuple((name,drop(v,path[1:]) if name==path[0] else v) for name,v in tree)
    out=list(tree)
    out[path[0]]=drop(out[path[0]],path[1:])
    return out


# (label, row, path, kind). The kinds are the model's; the names in the
# first three are the reader's own, read from its error texts.
PP=("p","p",0,1)
FIELDS=(
    ("u",ROW,("u",),"NtliPriv"),
    ("p.n",ROW,("p","n"),"usize"),
    ("asset",ROW,("p","p",0,0),"usize"),
    ("s",ROW,PP+("s",),"SziPriv"),
    ("e",ROW,PP+("e",),"NtlPriv"),
    ("l.I.l",ROW,PP+("l","I","l"),"nonzero"),
    ("l.I.u",ROW,PP+("l","I","u"),"NtliPriv"),
    ("l.C",ROW_CROSS,PP+("l","C"),"nonzero"),
    ("f.a",ROW,PP+("f","a"),"NtliPriv"),
    ("f.o",ROW,PP+("f","o"),"NtliPriv"),
    ("f.c",ROW,PP+("f","c"),"NtliPriv"),
    ("M",ROW,PP+("M",),"nonzero"),
    ("D.a",ROW,("D",0,1,"a"),"u64"),
    ("D.c",ROW,("D",0,1,"c"),"u64"),
    ("S.s",ROW,("S","s"),"u64"),
    ("S.r",ROW,("S","r"),"u64"),
    ("r",ROW,("r",),"u64"),
)
NUMBERS=(0,1,127,128,255,256,65535,65536,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<64)-1,
         -1,-32,-33,-128,-129,-32769,-(1<<31)-1,-(1<<63))
FORMS=tuple((str(n),n) for n in NUMBERS)+(
    ("u64 5",Raw(bytes.fromhex("cf0000000000000005"))),
    ("i64 5",Raw(bytes.fromhex("d30000000000000005"))),
    ("i8 5",Raw(bytes.fromhex("d005"))),
    ("u64 0",Raw(bytes.fromhex("cf0000000000000000"))),
    ("nil",None),("true",True),("false",False),("text",'zz'),("empty text",""),
    ("[]",[]),("[5]",[5]),("[5,6]",[5,6]),("[5,text]",[5,"zz"]),("[5,[6]]",[5,[6]]),("[-5]",[-5]),("[0]",[0]),("[[5]]",[[5]]),("[text]",["zz"]),
    ("[nil]",[None]),("[true]",[True]),("[2^63]",[1<<63]),("[2^32]",[1<<32]),
    ("{}",()),("{a:1}",(("a",1),)),
)
SIGNED={"NtliPriv","SziPriv"}
PRIV=SIGNED|{"NtlPriv"}
PLAIN={"usize":"usize","u64":"u64","nonzero":"a nonzero u32"}


def number(form):
    """The integer a form holds, and whether its marker is a signed one."""
    if isinstance(form,Raw):
        return int.from_bytes(form[1:],"big",signed=True),form[0]>=0xd0
    return form,form<0


def plain(kind,form,want):
    """A number read with no visitor of the node's own: `kind` is i64, u64, usize or nonzero."""
    if isinstance(form,Raw) or (isinstance(form,int) and not isinstance(form,bool)):
        value,_=number(form)
        low,high={"i64":(-(1<<63),(1<<63)-1),"nonzero":(1,(1<<32)-1)}.get(kind,(0,(1<<64)-1))
        return ("ok",value) if low<=value<=high else f"invalid value: integer `{value}`, expected {want}"
    if form is None:
        return f"invalid type: unit value, expected {want}"
    if isinstance(form,bool):
        return f"invalid type: boolean `{str(form).lower()}`, expected {want}"
    first=pack(form)[0]
    mark=0xa0 if 0xa0<=first<0xc0 else first&0xf0
    return f"marker {mark:#04x} {first-mark}"


def expect(kind,form):
    """("ok", value read) or the reader's refusal."""
    if kind not in PRIV:
        return plain(kind,form,PLAIN[kind])
    inner="i64" if kind in SIGNED else "u64"
    want=f"{inner} for {kind}"
    if isinstance(form,Raw) or (isinstance(form,int) and not isinstance(form,bool)):
        value,signed=number(form)
        if kind in SIGNED and value>=1<<63:
            return f"invalid value {value} for {kind} when visiting u64"
        if kind not in SIGNED and value<0:
            return f"invalid value {value} for {kind} when visiting i64"
        return "ok",value
    if form is None:
        return f"invalid type: unit value, expected {want}"
    if isinstance(form,bool):
        return f"invalid type: boolean `{str(form).lower()}`, expected {want}"
    if isinstance(form,str):
        return f'invalid type: string "{form}", expected {want}'
    if isinstance(form,tuple):
        return f"invalid type: map, expected {want}"
    # A list: its first item is the number, read as a plain i64 or u64; the rest is skipped.
    if not form:
        return f"invalid length 0, expected {want}"
    return plain(inner,form[0],inner)


def wrap(row):
    return ur.wrap(pack([[USER,row]]))


# Inputs about names: (label, row, expected row or refusal).
def shapes():
    isolated=lambda name: sub(ROW,PP+("l",),((name,(("l",3),("u",-9))),))
    cross=lambda name: sub(ROW,PP+("l",),((name,3),))
    yield "unknown name in the row",ROW+(("zz",[1,(("a",None),)]),),ROW
    yield "unknown name in the position",sub(ROW,PP,POSITION+(("u",4),)),ROW
    yield "unknown name in the funding",sub(ROW,PP+("f",),(("a",5),("o",-6),("c",7),("zz",True))),ROW
    yield "unknown name in the leverage",sub(ROW,PP+("l","I"),(("l",3),("u",-9),("zz","zz"))),ROW
    yield "unknown name in a day",sub(ROW,("D",0,1),(("a",3),("c",4),("zz",1))),ROW
    yield "unknown name in S",sub(ROW,("S",),(("s",11),("r",13),("zz",1))),ROW
    yield "u twice",ROW+(("u",1),),"duplicate field `u`"
    yield "r twice",ROW+(("r",1),),"duplicate field `r`"
    yield "s twice in the position",sub(ROW,PP,POSITION+(("s",1),)),"duplicate field `s`"
    yield "a twice in a day",sub(ROW,("D",0,1),(("a",3),("c",4),("a",1))),"duplicate field `a`"
    yield "leverage Isolated",isolated("Isolated"),ROW
    yield "leverage Cross",cross("Cross"),ROW_CROSS
    yield "leverage C",cross("C"),ROW_CROSS
    for name in ("X","c","cross","i",""):
        yield f"leverage {name!r}",cross(name),f"unknown variant `{name}`, expected one of `C`, `Cross`, `I`, `Isolated`"
    yield "leverage as text C",sub(ROW,PP+("l",),"C"),"invalid type: unit variant, expected newtype variant"
    yield "fields in another order",tuple(reversed(ROW)),ROW
    yield "position fields in another order",sub(ROW,PP,tuple(reversed(POSITION))),ROW


def cases():
    """(group, label, input with names, expectation)."""
    for name,row,path,kind in FIELDS:
        for label,form in FORMS:
            want=expect(kind,form)
            if not isinstance(want,str):
                # The writer leaves out a number that is zero, except these two.
                gone=want[1]==0 and name not in ("asset","l.I.u")
                want=drop(row,path) if gone else sub(row,path,want[1])
            yield name,label,sub(row,path,form),want
    for label,row,want in shapes():
        yield "names",label,row,want


def target(cpu,keys=rt.KEYS,fill=rt.POISON,strict=True):
    lines,wrong=[],[]
    for group,label,row,want in cases():
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(wrap(row),fill)
        if isinstance(got,str):
            outcome="refused: "+got
            fits=got==want
        else:
            outcome="read"
            fits=not isinstance(want,str) and got[1]==pack([[USER,want]])
        if not fits:
            wrong.append(f"{group} {label}: {outcome} {'' if isinstance(got,str) else ur.decode(got[1])[0]} want {want}")
        lines.append("\t".join((group,label,pack(row).hex(),outcome,"-" if isinstance(got,str) else got[1].hex())))
    if strict:
        require(not wrong,"\n".join(wrong[:60]))
    return lines,wrong


# (address of the changed byte, original, replacement, change). Each site was found by
# comparing the instructions run for an accepted and a refused input, then read.
MUTATIONS=[
    (0x33f77dc,0x78,0x79,"0x33f75a0: js -> jns: the sign test on an unsigned number for NtliPriv"),
    (0x33e9a2c,0x78,0x79,"0x33e97f0: js -> jns: the sign test on an unsigned number for SziPriv"),
    (0x33ee5cf,0x78,0x79,"0x33ee380: js -> jns: the sign test on a signed number for NtlPriv"),
    (0x348eb94,0x79,0x78,"0x348e980: jns -> js: the sign test on a signed number for a u64"),
    (0x14b7cb4,0x79,0x78,"0x14b7aa0: jns -> js: the sign test on a signed number for a usize"),
    (0x348645d,0x82,0x83,"0x34861d0: jb -> jae: the test that a number fits 32 bits"),
    (0x3486238,0x85,0x84,"0x34861d0: jne -> je after `test cl,cl` at 0x3486235: the branch a one-byte number takes when it is not zero"),
    (0x23bb7b8,0x74,0x75,"0x23bb7a0: je -> jne after `test r12d,r12d`: the empty-list test for NtliPriv"),
    (0x25cdb98,0x74,0x75,"0x25cdb80: je -> jne: the empty-list test for SziPriv"),
    (0x2d114b8,0x74,0x75,"0x2d114a0: je -> jne: the empty-list test for NtlPriv"),
    (0x1a219d5,0x01,0x02,"0x1a212f0: `cmp qword [rsp+0x1c0],1` -> 2 before `je`: the test that `u` was already read"),
]
SAMPLE=(("u","1"),("u","9223372036854775807"),("u","9223372036854775808"),("u","[5]"),("u","[]"),
        ("s","u64 5"),("s","18446744073709551615"),("s","[5]"),("s","[]"),
        ("e","i64 5"),("e","-9223372036854775808"),("e","[5]"),("e","[]"),
        ("r","i64 5"),("r","-9223372036854775808"),("p.n","i64 5"),("p.n","-9223372036854775808"),
        ("M","1"),("M","u64 5"),("M","4294967296"),("M","0"),("M","u64 0"),
        ("names","unknown name in the row"),("names","u twice"))


def sample(image,patches=None,keys=rt.KEYS,fill=rt.POISON):
    cpu=Forms(image,patches)
    inputs={(group,label):row for group,label,row,_ in cases()}
    out=[]
    for key in SAMPLE:
        cpu.begin()
        cpu.hasher=keys
        try:
            got=cpu.trip(wrap(inputs[key]),fill)
            out.append(got if isinstance(got,str) else got[1].hex())
        except AttributeError:
            out.append("stopped: call of a function outside the listed ones")
        except ro.STOPS as stop:
            out.append("stopped: "+" ".join(str(stop).split())[:80])
    return out


def controls(image):
    before=sample(image)
    require(not any(v.startswith("stopped") for v in before),"sample runs")
    require(sample(image,keys=rt.OTHER_KEYS)==before,"other hasher keys")
    require(sample(image,fill=0)==before,"other fill of the record")
    records=[]
    for pc,old,new,note in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        after=sample(image,{pc:new})
        changed=[f"{group} {label}" for (group,label),a,b in zip(SAMPLE,before,after) if a!=b]
        require(changed,f"mutation {pc:#x}: same")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,changed=changed))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    require(image.exact_fde(READER[0])==READER,"reader")
    for entry,end in CALLEES.items():
        require(image.exact_fde(entry)==(entry,end),f"function {entry:#x}")
    cpu=Forms(image)
    lines,_=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in CALLEES),"every listed function entered")
    rows=[v.split("\t") for v in lines]
    tally=dict(read=sum(v[3]=="read" for v in rows),refused=sum(v[3]!="read" for v in rows))
    result=dict(sha256=TARGET,reader=[hex(v) for v in READER],list_writer=hex(LIST),
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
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
    print(f"reader {READER[0]:#x}..{READER[1]:#x}, list writer {LIST:#x}, {len(CALLEES)} more functions entered "
          f"({result['callee_bytes']} bytes)")
    print(f"{len(rows)} inputs: {tally['read']} read and written back as the model says, {tally['refused']} refused as the model says")
    kinds={name:kind for name,_,_,kind in FIELDS}
    for name in [v[0] for v in FIELDS]+["names"]:
        mine=[v for v in rows if v[0]==name]
        print(f"{name} ({kinds.get(name,'-')}): {sum(v[3]=='read' for v in mine)} read, {sum(v[3]!='read' for v in mine)} refused")
    for kind in ("NtliPriv","SziPriv","NtlPriv","usize","u64","nonzero"):
        names={name for name,_,_,k in FIELDS if k==kind}
        seen=sorted({(v[1],v[3]) for v in rows if v[0] in names})
        require(len(seen)==len(FORMS),f"{kind}: one outcome per form")
        print(f"{kind}: every field gives the same outcome for each of the {len(FORMS)} forms")
        for why in sorted({o for _,o in seen if o!="read"}):
            print(f"  {why}: "+", ".join(label for label,o in seen if o==why))
    print("control: other hasher keys, same bytes; other fill of record words +0 and +8, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: changed: {'; '.join(row['changed'])}")
    print("ok")


if __name__=="__main__":
    main()
