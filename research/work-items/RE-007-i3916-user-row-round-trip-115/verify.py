"""RE-007 #3916. User rows read by node #115's MessagePack reader of `UserStates` and written back.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
import datetime
import importlib.util
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent


def load(name,packet):
    spec=importlib.util.spec_from_file_location(name,HERE.parent/packet/"verify.py")
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


# The reader's machine, and the three packets whose vectors are the inputs.
rt=load("user_states_round_trip","RE-007-i3916-user-states-round-trip-115")
ps=load("user_state_positions","RE-007-i3916-perp-user-state-positions-115")
dv=load("user_state_daily_volumes","RE-007-i3916-perp-user-state-daily-volumes-115")
us,st,ro,x,p,require,digest,blob=rt.us,rt.st,rt.ro,rt.x,rt.p,rt.require,rt.digest,rt.blob
text,who=rt.text,rt.who
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==rt.TARGET==ps.TARGET==dv.TARGET,"node #115")
READER=rt.READER
LIST=us.LIST
TREE=1<<63
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
PACKETS=(("row","RE-007-i3916-perp-user-state-rmp-115"),("positions","RE-007-i3916-perp-user-state-positions-115"),
         ("days","RE-007-i3916-perp-user-state-daily-volumes-115"))
# Functions entered on these inputs that the earlier packets do not list: entry -> end of its FDE.
CALLEES={
    0x1620be0:0x1621728,0x16219c0:0x16219f9,0x1621a00:0x1621a39,0x1621c80:0x1621cb1,0x1621cc0:0x1621d20,
    0x1621d20:0x1621d4f,0x1621d50:0x1621d81,0x1624bc0:0x1624e7b,0x1627430:0x1627af5,0x1627be0:0x1627c66,
    0x1627e60:0x16284c7,0x16288c0:0x1628a3e,0x162ab10:0x162ac38,0x17b62b0:0x17b64da,0x17ce890:0x17cf284,
    0x17e3120:0x17e3a60,0x18d4f40:0x18d5759,0x19a7cd0:0x19a83b9,0x1a0ea30:0x1a10095,0x1b1b600:0x1b1c121,
    0x1b2ee70:0x1b30109,0x1bb6b90:0x1bb810b,0x1bd5ae0:0x1bd6460,0x1be12b0:0x1be2370,0x1cfab50:0x1cfb39b,
    0x1d23640:0x1d24076,0x22c86c0:0x22c8861,0x22cdf20:0x22ce0c1,0x23b17f0:0x23b1971,0x23b6100:0x23b6292,
    0x24d5580:0x24d56ea,0x24d6bc0:0x24d6d2a,0x25d1a00:0x25d1ac3,0x25d2060:0x25d20d6,0x26cb7a0:0x26cb850,
    0x26d09c0:0x26d0abe,0x26f9830:0x26f9999,0x27df730:0x27dfa28,0x28197a0:0x28199bf,0x2ce1990:0x2ce1ae4,
    0x2d129d0:0x2d12aa3,0x2d15d00:0x2d15d11,0x2dac7b0:0x2dac950,0x2dac950:0x2dacaee,0x36ebb00:0x36ebc08,
    0x36f4240:0x36f433f,0x36fbeb0:0x36fbfaf,0x36fda20:0x36fdb28,0x38dbaa0:0x38dbab9,0x3e15050:0x3e156be,
    0x3e37310:0x3e37a2e,0x3e39580:0x3e39bee,0x3e88250:0x3e8896e,0x423e250:0x423e738,0x4280cc0:0x428130b,
    0x4359350:0x4359412,0x435d310:0x435d3d6,0x43856d0:0x4385bfa,0x43931a0:0x4393998}
# Relocated words the run reads beyond those of the earlier packets.
SLOTS=(
    0x64054b8,0x6405500,0x64056a0,0x64056e8,0x6405730,0x6405778,0x64057c0,0x646c068,0x64dfc30,
    0x64e0bc0,0x64e1260,0x64e1b18,0x64e1b48,0x64e48b0,0x64e5730,0x64e5898,0x64e85a0,0x64e85a8,
    0x64e9d10,0x64ea2a8)


class Rows(rt.Reader):
    """The reader's machine plus the writers of positions and daily volumes."""

    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|frozenset(ps.SPANS)|frozenset(ps.CALLEES)|frozenset(dv.SPANS)|frozenset(dv.CALLEES)|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        self.step_limit=20_000_000

    def trip(self,raw,fill=rt.POISON):
        """Read `raw`; write the list of users the reader built, without and with names."""
        out,why=self.read(raw,fill)
        if why is not None:
            return why
        m=self.memory
        # A row is 0x98 bytes: positions at +0, daily volumes at +0x28.
        rows,count=m.read(out+8,8),m.read(out+16,8)
        form=lambda at: "-" if not m.read(at+0x18,8) else f"tree/{m.read(at+0x10,8)}" if m.read(at,8)==TREE else "ring"
        shape=";".join(f"p={form(rows+0x98*i)},D={form(rows+0x98*i+0x28)}" for i in range(min(count,3))) or "-"
        return us.States.call(self,LIST,out,False),us.States.call(self,LIST,out,True),shape


# The model: decode the bytes with names, put positions by asset and days by date, encode again.
def decode(raw,at=0):
    b=raw[at]
    if b<0x80:
        return b,at+1
    if b>=0xe0:
        return b-256,at+1
    if 0xa0<=b<0xc0 or b==0xd9:
        size,at=(b&31,at+1) if b!=0xd9 else (raw[at+1],at+2)
        return raw[at:at+size].decode(),at+size
    if b in (0xcc,0xcd,0xce,0xcf):
        size=1<<(b-0xcc)
        return int.from_bytes(raw[at+1:at+1+size],"big"),at+1+size
    if b in (0xd0,0xd1,0xd2,0xd3):
        size=1<<(b-0xd0)
        return int.from_bytes(raw[at+1:at+1+size],"big",signed=True),at+1+size
    if b in (0xc2,0xc3):
        return b==0xc3,at+1
    if 0x90<=b<0xa0 or b==0xdc:
        count,at=(b&15,at+1) if b!=0xdc else (int.from_bytes(raw[at+1:at+3],"big"),at+3)
        out=[]
        for _ in range(count):
            item,at=decode(raw,at)
            out.append(item)
        return out,at
    require(0x80<=b<0x90,f"marker {b:#x}")
    out=[]
    at+=1
    for _ in range(b&15):
        key,at=decode(raw,at)
        item,at=decode(raw,at)
        out.append((key,item))
    return tuple(out),at


def encode(v):
    if isinstance(v,bool):
        return bytes([0xc2+v])
    if isinstance(v,int):
        return us.unsigned(v) if v>=0 else us.signed(v)
    if isinstance(v,str):
        return text(v)
    if isinstance(v,list):
        return rt.group([encode(item) for item in v])
    require(len(v)<16,"struct")
    return bytes([0x80+len(v)])+b"".join(encode(k)+encode(item) for k,item in v)


def kept(rows):
    """The list of users as the reader is expected to keep it, or the reason it refuses."""
    out=[]
    for user,value in rows:
        fields=[]
        for name,item in value:
            if name=="p":
                inner=[]
                for key,sub in item:
                    if key=="p":
                        if len({asset for asset,_ in sub})<len(sub):
                            return "duplicate key"
                        for _,position in sub:
                            # Leverage is {C: n} or {I: {l: n, u: usd}}; n is refused when zero.
                            kind,number=dict(position).get("l",(("C",1),))[0]
                            # So is the table number M.
                            if (number if kind=="C" else dict(number)["l"])==0 or dict(position).get("M")==0:
                                return "invalid value: integer `0`, expected a nonzero u32"
                        sub=sorted(sub,key=lambda pair: pair[0])
                    inner.append((key,sub))
                item=tuple(inner)
            if name=="D":
                if len({date for date,_ in item})<len(item):
                    return "duplicate key"
                item=sorted(item,key=lambda pair: pair[0])
            fields.append((name,item))
        out.append([user,tuple(fields)])
    if len({user for user,_ in out})<len(out):
        return "duplicate key"
    return out


USER=text("0x"+who(1).hex())


def one(value):
    return b"\x91\x92"+USER+value


def wrap(rows):
    """`UserStates` with names whose only content is the list of users `rows`."""
    values=(rows,b"\x90",b"\xc2",b"\x90",rt.TRACKER[True],b"\x90")
    return b"\x86"+b"".join((b"" if name=="open_order_tracker" else text(name))+v for name,v in zip(st.NAMES,values))


def date(i):
    return (datetime.date(1970,1,1)+datetime.timedelta(days=i)).isoformat()


def extra(found):
    """Inputs beyond the vectors of the three packets: (label, list of users with names)."""
    out=[]
    position=lambda asset,size: [asset,(("s",size),("M",1))]
    day=lambda i,a: [date(i),(("a",a),("c",a+1))]
    row=lambda *fields: one(encode(tuple(fields)))
    positions=lambda items: ("p",(("p",items),("n",len(items))))
    out.append(("positions,unsorted",row(positions([position(7,1),position(2,2),position(4,3)]))))
    out.append(("positions,repeat",row(positions([position(7,1),position(2,2),position(7,3)]))))
    # Assets past the signed range, and days of other centuries, out of order.
    out.append(("positions,wide",row(positions([position(rt.M64,1),position(1,2),position(1<<63,3),position(256,4)]))))
    out.append(("days,wide",row(("D",[[d,(("a",1),)] for d in ("2026-12-24","1970-01-01","0999-12-31","2026-02-03")]))))
    for count in (63,64,65,200):
        out.append((f"positions={count}",row(positions([position((i*37)%1009,i+1) for i in range(count)]))))
    out.append(("days,unsorted",row(("D",[day(9,1),day(2,2),day(400,3)]))))
    out.append(("days,repeat",row(("D",[day(9,1),day(2,2),day(9,3)]))))
    for count in (63,64,65,200):
        out.append((f"days={count}",row(("D",[day((i*37)%1009,i+1) for i in range(count)]))))
    # One row with every field, which none of the three packets holds: the pieces are their vectors.
    field=lambda key,name: dict(decode(found[key])[0][0][1])[name]
    whole=(("u",-7),("p",field(("positions","tree=3"),"p")),("D",field(("days","tree=3"),"D")),
           ("l",field(("row","l=1970/1/0/1000"),"l")),("S",(("s",11),("r",13))),("r",5))
    out.append(("every field",one(encode(whole))))
    out.append(("every field, three users",b"\x93"+b"".join(
        b"\x92"+text("0x"+who(i).hex())+encode(whole if i!=5 else whole[:1]) for i in (9,5,2))))
    out.append(("users,repeat",b"\x92"+(b"\x92"+USER+encode(whole))*2))
    return out


def cases():
    """(group, label, list of users with names, list without names from the same vector or None)."""
    out=[]
    found={}
    for group,packet in PACKETS:
        for line in (HERE.parent/packet/"vectors.tsv").read_text().splitlines():
            cells=line.split("\t")
            plain,named=bytes.fromhex(cells[-2]),bytes.fromhex(cells[-1])
            if group!="row":
                plain,named=one(plain),one(named)
            found[group,cells[0]]=named
            out.append((group,cells[0],named,plain))
    for label,named in extra(found):
        out.append(("more",label,named,None))
    return out


def target(cpu,keys=rt.KEYS,fill=rt.POISON):
    lines=[]
    tally=dict(same=0,reordered=0,rejected=0,again=0)
    for group,label,rows,plain in cases():
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(wrap(rows),fill)
        tree,end=decode(rows)
        require(end==len(rows) and encode(tree)==rows,f"{label}: the input is in its shortest form")
        want=kept(tree)
        if isinstance(got,str):
            require(want==got,f"{group} {label}: {got}")
            outcome,cells="rejected: "+got,("-","-","-")
            tally["rejected"]+=1
        else:
            require(not isinstance(want,str),f"{group} {label}: accepted")
            require(got[1]==encode(want),f"{group} {label}: bytes with names")
            same=got[1]==rows
            if same and plain is not None:
                require(got[0]==plain,f"{group} {label}: bytes without names")
            outcome="same" if same else "reordered"
            tally[outcome]+=1
            # A second pass over the rewrite changes nothing.
            cpu.begin()
            cpu.hasher=keys
            require(cpu.trip(wrap(got[1]),fill)==got,f"{group} {label}: second pass")
            tally["again"]+=1
            cells=(got[2],got[0].hex(),got[1].hex())
        lines.append("\t".join((group,label,rows.hex(),outcome)+cells))
    return lines,tally


# (address of the changed byte, original, replacement, change)
MUTATIONS=[
    (0x2dac840,0x40,0x41,"0x2dac7b0: cmp r12,64 -> 65: the most positions kept as a ring"),
    (0x2dac9de,0x40,0x41,"0x2dac950: cmp r12,64 -> 65: the most days kept as a ring"),
    (0x27df953,0x84,0x85,"0x27df730: je -> jne: the branch to `duplicate key` for positions"),
    (0x28198e0,0x84,0x85,"0x28197a0: je -> jne: the branch to `duplicate key` for days"),
    # Found by comparing the instructions run for an accepted and a refused input.
    (0x26f1103,0x74,0x75,"0x26f1070: je -> jne after `test di,di`: the tag match in the probe of the table of users"),
    (0x3486233,0x75,0x74,"0x34861d0: jne -> je after `test r8d,r8d`: the test of a 32-bit number for zero"),
]
SAMPLE=(("row","quiet"),("positions","tree=3"),("days","tree=3"),("more","positions=64"),("more","positions=65"),
        ("more","days=64"),("more","days=65"),("more","positions,repeat"),("more","days,repeat"),
        ("more","every field"),("more","every field, three users"),("more","users,repeat"),
        ("positions","plain"),("positions","M=0"),("positions","l=C0"))


def sample(image,patches=None,keys=rt.KEYS,fill=rt.POISON):
    cpu=Rows(image,patches)
    inputs={(group,label):rows for group,label,rows,_ in cases()}
    out=[]
    for key in SAMPLE:
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(wrap(inputs[key]),fill)
        out.append(got if isinstance(got,str) else (got[0].hex(),got[1].hex(),got[2]))
    return out


def controls(image):
    before=sample(image)
    require(sample(image,keys=rt.OTHER_KEYS)==before,"other hasher keys")
    require(sample(image,fill=0)==before,"other fill of the record")
    records=[]
    for pc,old,new,note in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        try:
            after=sample(image,{pc:new})
            changed=[f"{group} {label}" for (group,label),a,b in zip(SAMPLE,before,after) if a!=b]
            outcome="changed: "+"; ".join(changed) if changed else "same"
        except AttributeError:
            outcome="stopped: call of a function outside the listed ones"
        except ro.STOPS as stop:
            outcome="stopped: "+" ".join(str(stop).split())[:80]
        require(outcome!="same",f"mutation {pc:#x}: {outcome}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,outcome=outcome))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    require(image.exact_fde(READER[0])==READER,"reader")
    for entry,end in CALLEES.items():
        require(image.exact_fde(entry)==(entry,end),f"function {entry:#x}")
    cpu=Rows(image)
    lines,tally=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in CALLEES),"every listed function entered")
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
    rows=[v.split("\t") for v in lines]
    for group in ("row","positions","days","more"):
        mine=[v for v in rows if v[0]==group]
        count=lambda word: sum(v[3].startswith(word) for v in mine)
        print(f"{group}: {len(mine)} inputs, {count('same')} come back byte for byte, {count('reordered')} in the kept order, "
              f"{count('rejected')} rejected")
    for why in sorted({v[3] for v in rows if v[3].startswith("rejected")}):
        print(f"{sum(v[3]==why for v in rows)} {why}")
    print(f"{tally['again']} rewrites read again: each gives the same bytes and the same shape")
    print("control: other hasher keys, same bytes; other fill of record words +0 and +8, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['change']}: {row['outcome']}")
    print("ok")


if __name__=="__main__":
    main()
