"""RE-007 #3916. Several entries in the lists and maps of `Clearinghouse` through node #115's reader and writer: the order they come back in, and a key given twice.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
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


el=load("clearinghouse_elements","RE-007-i3916-clearinghouse-elements-115")
cd,rt,ro,p,x,require,digest,blob=el.cd,el.rt,el.ro,el.p,el.x,el.require,el.digest,el.blob
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==el.TARGET,"node #115")
READER,WRITER=el.READER,el.WRITER
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
# Functions entered on these inputs that the earlier packets do not list, with their ends.
CALLEES={
    0x17b0f10:0x17b1129,0x1bcc0e0:0x1bcc7c9,0x1bcc7d0:0x1bcd19d,0x1cb5110:0x1cb58b7,0x22e20d0:0x22e213e,
    0x23292a0:0x2329344,0x26c7270:0x26c737e,0x26c8680:0x26c86f6,0x26c9cd0:0x26c9d46,0x26cbaf0:0x26cbbf1,
    0x26cc800:0x26cc8df,0x26ce1c0:0x26ce3ea,0x26cf620:0x26cf874,0x26d1140:0x26d13be,0x26d2800:0x26d28df,
    0x3d4d420:0x3d4d627,
}
SLOTS=(
)


class Order(el.Elements):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})


# The model. The five collections of `user_states` are in user-states-round-trip and are not
# repeated. For each of the other twenty: what it is, and five keys in an order that is not theirs.
#   map:  an entry is [key, value]; comes back by key; a key given twice is refused.
#   set:  an entry is the key; comes back by key; a key given twice is kept once.
#   list: comes back as given; an entry given twice is kept twice.
ADDRESS=lambda n: "0x"+"00"*18+f"{n:04x}"
NUMBERS=(300,2,70000,1,65)
# One address has its first byte set and the rest zero: it is last if the bytes are compared
# from the first on and as unsigned.
ADDRESSES=(ADDRESS(0x0300),ADDRESS(0x0002),"0x80"+"00"*19,ADDRESS(0x0001),ADDRESS(0x0041))
DATES=("2026-12-24","2025-01-31","2027-01-01","2026-02-28","2026-12-03")
S=lambda name: (("s",name),)
P=lambda asset,kind: (("p",[asset,kind]),)
# The oracle key: `s` before `p`; in `s` usdtUsdcPx before nativePx; in `p` by asset, then
# Spot, Mark, ExternalPerp.
ORACLE=(P(1,"Spot"),S("nativePx"),P(0,"ExternalPerp"),S("usdtUsdcPx"),P(0,"Spot"),P(1,"Mark"),P(0,"Mark"))
KINDS=("Spot","Mark","ExternalPerp")


def rank(key):
    """Where a key stands among keys of its type."""
    if isinstance(key,int):
        return (key,)
    if isinstance(key,str):
        return (bytes.fromhex(key[2:]),) if key.startswith("0x") else (key,)
    name,value=key[0]
    if name=="s":
        return (0,("usdtUsdcPx","nativePx").index(value))
    return (1,value[0],KINDS.index(value[1]))


MAP,SET,LIST="map","set","list"
COLLECTIONS=(
    (("meta","universe"),LIST,("A","c","B","a","AA")),
    (("meta","marginTableIdToMarginTable"),MAP,NUMBERS),
    (("oracle","pxs2"),LIST,NUMBERS),
    (("oracle","ror","ktm"),MAP,ORACLE),
    (("oracle","ror","utl"),MAP,ADDRESSES),
    (("oracle","ror","roc","kto"),MAP,ORACLE),
    (("oracle","msoe","e"),MAP,NUMBERS),
    (("oracle","lmpe"),MAP,NUMBERS),
    (("oracle","psro"),MAP,NUMBERS),
    (("oracle","pmpo"),MAP,NUMBERS),
    (("oracle","pmep"),MAP,NUMBERS),
    (("oracle","mpcg"),MAP,ORACLE),
    (("daily_exchange_scaled_and_raw_vlms",),MAP,DATES),
    (("halted_assets",),SET,NUMBERS),
    (("override_max_signed_distances_from_oracle",),MAP,NUMBERS),
    (("isolated_external",),MAP,NUMBERS),
    (("isolated_oracle",),MAP,NUMBERS),
    (("moh","Main","asset_to_recent_oi"),MAP,NUMBERS),
    (("moh","Main","override_max_oi_per_second"),MAP,NUMBERS),
    (("moh","Main","assets_at_open_interest_cap"),SET,NUMBERS),
)
SPECS=dict(el.ELEMENTS)
require(all(path in SPECS for path,_,_ in COLLECTIONS),"every collection has an entry in clearinghouse-elements")
require(len(SPECS)-len(COLLECTIONS)==5 and all(path[0]=="user_states" for path in SPECS if path not in
        {c[0] for c in COLLECTIONS}),"the five left out are those of user_states")


def entry(path,key):
    """The entry of clearinghouse-elements for this collection, every field given, with this key."""
    base=el.render(SPECS[path])
    if path==("meta","universe"):
        return tuple((name,key if name=="name" else value) for name,value in base)
    if path==("oracle","pxs2"):
        # The time is given, so that the form without names has its three elements.
        return [(("u",el.TIME),("p",key),("d",1))]*3
    return [key]+base[1:] if isinstance(base,list) else key


def cases():
    """(group, label, input, expected bytes with names | refusal text)."""
    for path,kind,keys in COLLECTIONS:
        name="/".join(path)
        made=lambda ks: cd.pack(el.placed(path,[entry(path,k) for k in ks]))
        ordered=list(keys) if kind==LIST else sorted(keys,key=rank)
        yield "order",f"{name}: {len(keys)} as given",made(keys),made(ordered)
        back=list(reversed(keys))
        yield "order",f"{name}: the other way",made(back),made(back if kind==LIST else ordered)
        a,b=keys[0],keys[1]
        for label,given in (("next to itself",(a,a)),("with another between",(a,b,a))):
            if kind==MAP:
                want="duplicate key"
            elif kind==SET:
                want=made(sorted(set(given),key=rank))
            else:
                want=made(given)
            yield "twice",f"{name}: {label}",made(given),want


def target(cpu,keys=rt.KEYS,fill=rt.POISON,strict=True):
    lines,wrong=[],[]
    for group,label,raw,want in cases():
        cpu.begin()
        cpu.hasher=keys
        got=cpu.trip(raw,fill)
        note="-"
        if isinstance(got,str):
            outcome,cell,fits="refused: "+got,"-",got==want
        else:
            outcome,cell,fits="read",got[1].hex(),got[1]==want
            # What the writer gave is read again, with names and without.
            cpu.begin()
            cpu.hasher=keys
            again=cpu.trip(got[1],fill)
            cpu.begin()
            cpu.hasher=keys
            plain=cpu.trip(got[0],fill)
            fits=fits and again==got and plain==got
            note="read again with names and without" if again==got and plain==got else "not read again"
        if not fits:
            wrong.append(f"{group} {label}: {outcome} {cell[:200]} {note}")
        lines.append("\t".join((group,label,raw.hex(),outcome,cell,note)))
    if strict:
        require(not wrong,"\n".join(wrong[:40]))
    return lines,wrong


# (address of the changed byte, original, replacement, what the instruction is, sample input it was found with).
# Each is the jump back in the loop that walks the sorted entries two at a time: taken while the
# two keys differ. With `jmp` in its place no pair is ever found equal.
MUTATIONS=[
    (0x2da0d22,0x75,0xeb,"0x2da0cd0: `cmp edx,[rcx+0x48]; jne`: two neighbours have the same table id (the test is in margin-table-snapshot-load)",
     ("twice","meta/marginTableIdToMarginTable: next to itself")),
    (0x2d9b4f6,0x75,0xeb,"0x2d9b480: `cmp edx,0xffff; jne` after `pcmpeqb` on 16 and 4 bytes: two neighbours are the same address",
     ("twice","oracle/ror/utl: next to itself")),
    (0x2da60b2,0x75,0xeb,"0x2da6060: `cmp edx,[rcx+0x18]; jne`: two neighbours have the same date word",
     ("twice","daily_exchange_scaled_and_raw_vlms: next to itself")),
    (0x2d9edd4,0x75,0xeb,"0x2d9ed80: `cmp rdx,[rcx]; jne`: two neighbours have the same asset",
     ("twice","moh/Main/asset_to_recent_oi: next to itself")),
    (0x2da3bc4,0x75,0xeb,"0x2da3b70: `cmp rdx,[rcx]; jne`: two neighbours have the same asset",("twice","oracle/psro: next to itself")),
]
SAMPLE=(("order","oracle/mpcg: 7 as given"),("order","halted_assets: 5 as given"),("twice","halted_assets: next to itself"),
        ("twice","meta/universe: next to itself"),("order","oracle/pxs2: the other way"),
        ("order","meta/marginTableIdToMarginTable: 5 as given"),("order","oracle/ror/utl: 5 as given"),
        ("order","daily_exchange_scaled_and_raw_vlms: 5 as given"),("order","moh/Main/asset_to_recent_oi: 5 as given"),
        ("order","oracle/psro: 5 as given"))+tuple((row[4][0],row[4][1].replace("next to itself","with another between"))
                                                   for row in MUTATIONS)+tuple(row[4] for row in MUTATIONS)


def sample(image,patches=None,keys=rt.KEYS,fill=rt.POISON):
    cpu=Order(image,patches)
    inputs={(case[0],case[1]):case[2] for case in cases()}
    out=[]
    for key in SAMPLE:
        cpu.begin()
        cpu.hasher=keys
        try:
            got=cpu.trip(inputs[key],fill)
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
    for pc,old,new,note,key in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        after=sample(image,{pc:new})
        at=SAMPLE.index(key)
        changed=[f"{group} {label}" for (group,label),a,b in zip(SAMPLE,before,after) if a!=b]
        require(changed,f"mutation {pc:#x}: same")
        shown=after[at] if len(after[at])<100 else "read"
        records.append(dict(at=hex(pc),original=old,replacement=new,instruction=note,found_with=" ".join(key),
                            then=shown,changed=changed))
    return records


def depends():
    """SHA-256 of every earlier packet's verifier this run loaded. A change in any of them shows
    as record drift. The files under tools/ are maintained and are not pinned."""
    here=Path(__file__).resolve()
    root=here.parents[1]
    out={}
    for module in list(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if not name:
            continue
        path=Path(name).resolve()
        if root in path.parents and path!=here:
            out[path.parent.name]=digest(path.read_bytes())
    return dict(sorted(out.items()))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    for entry_,end in CALLEES.items():
        require(image.exact_fde(entry_)==(entry_,end),f"function {entry_:#x}")
    cpu=Order(image)
    lines,_=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.seen for a in CALLEES),"every listed function entered")
    rows=[v.split("\t") for v in lines]
    kinds={"/".join(path):kind for path,kind,_ in COLLECTIONS}
    tally={g:dict(read=sum(v[0]==g and v[3]=="read" for v in rows),refused=sum(v[0]==g and v[3]!="read" for v in rows))
           for g in ("order","twice")}
    result=dict(sha256=TARGET,reader=[hex(v) for v in READER],writer=hex(WRITER),
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
                inputs=len(lines),outcomes=tally,vectors_sha256=digest(body.encode()),steps=cpu.steps,
                kinds={k:sum(v==k for v in kinds.values()) for k in (MAP,SET,LIST)},
                mutations=controls(image),depends=depends())
    text_=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text_)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text_==RECORDS.read_text(),"record drift")
    print(f"node #115 {TARGET}")
    print(f"reader {READER[0]:#x}..{READER[1]:#x}, writer {WRITER:#x}, {len(CALLEES)} more functions entered "
          f"({result['callee_bytes']} bytes)")
    print(f"{len(rows)} inputs, each as the model says")
    for g in ("order","twice"):
        print(f"{g}: {tally[g]['read']} read, {tally[g]['refused']} refused")
    read=[v for v in rows if v[3]=="read"]
    print(f"{len(read)} written results read again: {sum(v[5].startswith('read again') for v in read)} give the same bytes "
          "with names and without")
    for kind,what in ((MAP,"comes back by key; a key given twice is refused with `duplicate key`"),
                      (SET,"comes back by key; a key given twice is kept once"),
                      (LIST,"comes back as given; an entry given twice is kept twice")):
        print(f"{kind} ({result['kinds'][kind]}), {what}:")
        for name,k in kinds.items():
            if k==kind:
                print(f"  {name}")
    print("the oracle key comes back in this order:")
    for key in sorted(ORACLE,key=rank):
        print("  "+cd.pack(key).hex()+"  "+json.dumps(dict(key), sort_keys=True))
    print("control: other hasher keys, same bytes; other fill of record words +0 and +8, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['instruction']}; `{row['found_with']}` then gives: {row['then']}; "
              f"changed: {'; '.join(row['changed'])}")
    print("ok")


if __name__=="__main__":
    main()
