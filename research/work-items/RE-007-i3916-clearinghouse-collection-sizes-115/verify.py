"""RE-007 #3916. The maps and sets of `Clearinghouse` at 1, 2, 20, 21, 64 and 65 entries through node #115's reader and writer: what comes back, and which functions the reader enters at each size.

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


co=load("clearinghouse_collection_order","RE-007-i3916-clearinghouse-collection-order-115")
el,cd,rt,ro,p,x,require,digest,blob=co.el,co.cd,co.rt,co.ro,co.p,co.x,co.require,co.digest,co.blob
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==co.TARGET,"node #115")
READER,WRITER=co.READER,co.WRITER
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
SIZES=(1,2,20,21,64,65)
# Functions entered on these inputs that the earlier packets do not list, with their ends.
CALLEES={
    0x1cd8ca0:0x1cd96ac,0x1ce9540:0x1ce9d62,0x1cf11a0:0x1cf19e0,0x1d0f560:0x1d0fbc0,0x1d10fa0:0x1d1153f,
    0x1d21c20:0x1d22438,0x1d22440:0x1d22e19,0x1d24820:0x1d25054,0x1d27960:0x1d28215,0x1d445e0:0x1d44fa5,
    0x1d44fb0:0x1d457fb,0x22c27d0:0x22c2971,0x22c3e30:0x22c3fa9,0x22c3fb0:0x22c4116,0x22c4420:0x22c45a3,
    0x22c5200:0x22c5383,0x22c5980:0x22c5ae6,0x22c74c0:0x22c7643,0x22cedc0:0x22cef39,0x23a0500:0x23a067c,
    0x23a18b0:0x23a1a27,0x23a3010:0x23a3197,0x23a5040:0x23a51b7,0x23a7050:0x23a71d9,0x23a7810:0x23a7987,
    0x23aa350:0x23aa51e,0x23af470:0x23af5e7,0x23afff0:0x23b0171,0x23b2e90:0x23b3017,0x23b3bb0:0x23b3d4a,
    0x23b7320:0x23b74a7,0x23bab40:0x23bacb7,0x266a740:0x266a8bf,0x266adb0:0x266afda,0x266b210:0x266b3b6,
    0x266f8b0:0x266fa87,0x266fbc0:0x266fd59,0x2823ed0:0x2823fc0,0x2829aa0:0x2829ba0,0x36e1ef0:0x36e2032,
    0x36e3d30:0x36e3e3c,0x36e4b40:0x36e4c4c,0x36e7400:0x36e750c,0x36e88a0:0x36e89a8,0x36e8ce0:0x36e8dec,
    0x36e95a0:0x36e96ac,0x36e97c0:0x36e98af,0x36ea040:0x36ea182,0x36ea600:0x36ea6ef,0x36ea8f0:0x36eaa32,
    0x36ee5b0:0x36ee6f2,0x36f0fc0:0x36f10cc,0x36f1410:0x36f14ff,0x36f4430:0x36f453c,0x36f4bf0:0x36f4cf6,
    0x36f61e0:0x36f62cf,0x36f71b0:0x36f72bc,0x36f9bd0:0x36f9cbf,0x36fb3d0:0x36fb4dc,0x36fc3f0:0x36fc4df,
    0x36fe590:0x36fe6a4,0x37016d0:0x37017e4,0x37021e0:0x37022ec,0x3703180:0x3703288,0x3703a40:0x3703b46,
    0x37c6000:0x37c621b,0x37c6220:0x37c6448,0x37c6590:0x37c67b9,0x37c9260:0x37c9488,0x37ca280:0x37ca490,
    0x37cd760:0x37cd984,0x37ce450:0x37ce67a,0x3da6b50:0x3da6cc4,0x3da7270:0x3da73c4,0x3de2e50:0x3de34f1,
    0x3deda30:0x3dee24c,0x3e0b0c0:0x3e0b96e,0x3e0e720:0x3e0ed8e,0x3e142b0:0x3e14943,0x3e23370:0x3e23b93,
    0x3e2bcc0:0x3e2c361,0x3e32150:0x3e327f1,0x3e3c070:0x3e3c711,0x3e462f0:0x3e4695e,0x3e46960:0x3e47183,
    0x3e5a790:0x3e5ae44,0x3e60900:0x3e60fb4,0x3e65670:0x3e65d0c,0x3e65d10:0x3e663b1,0x3e7b9b0:0x3e7c1cc,
    0x3e7eb70:0x3e7f20c,0x3e806c0:0x3e80d5c,0x3e83150:0x3e8386e,0x3e84760:0x3e84dfc,0x3e897e0:0x3e89e81,
    0x3e8d9f0:0x3e8e091,0x3e8ee40:0x3e8f4e1,0x3e9a790:0x3e9ae23,0x3ea19a0:0x3ea20be,0x3eb5640:0x3eb5eee,
    0x423c070:0x423c851,0x42426b0:0x4242e90,0x424ac90:0x424b178,0x424dee0:0x424e52e,0x4257290:0x42578db,
    0x42586a0:0x4258cee,0x425fb20:0x426016e,0x426ed10:0x426f597,0x427f590:0x427fb4a,0x42a5a10:0x42a605e,
    0x42ad290:0x42ad84a,0x42d4340:0x42d4934,0x42f8620:0x42f8c6e,0x4359a80:0x4359b42,0x4359d70:0x4359f0e,
    0x4359fe0:0x435a182,0x435a870:0x435a94c,0x435d080:0x435d222,0x435f1f0:0x435f2b2,0x435f880:0x435f942,
    0x4360ea0:0x4360f5f,0x43639d0:0x4363ca2,0x4364dc0:0x4365042,0x4367000:0x436729d,0x436ad70:0x436b0e5,
    0x4381440:0x4381bf6,0x4384f40:0x43856c6,0x43878e0:0x4387d7d,0x438a320:0x438a9da,0x4396d70:0x439763e,
    0x4399f30:0x439a5ea,0x439eb80:0x439f242,0x43a3830:0x43a4036,0x43adc90:0x43ae12d,
}
SLOTS=(
    0x64e51d8,0x64e5238,0x64e52b0,0x64e5350,0x64e53f0,0x64e5418,0x64e54f0,0x64e5680,0x64e56b8,
    0x64e57a0,0x64e57e0,0x64e58f0,0x64e5a08,0x64e8180,0x64e81e0,0x64e81f8,0x64e8250,0x64e8270,
    0x64e8300,0x64e8340,0x64e83e0,0x64e8418,0x64e84c8,0x64e84e8,0x64e8530,0x64e8560,0x64e9738,
    0x64e99f0,0x64e9a28,0x64e9a90,0x64e9b90,0x64e9c20,0x64e9f70,0x64ea030,0x64ea038,0x64ea1c8,
    0x64ea250,0x64ea268,0x64ea2c0)
# For each map and set: the functions the reader enters for the first time at 2, at 21 and at 65
# entries, and those it enters at 64 and no longer at 65. Typed in from a run; checked by every run.
STAGES={
    'meta/marginTableIdToMarginTable':((0x26c7270,), (0x36ea8f0,0x3e83150,0x4257290,0x43a3830,), (0x1d445e0,0x22c3e30,0x23aa350,0x266f8b0,0x2829aa0,0x36e1ef0,0x3ea19a0,0x435f1f0,), (0x24d49f0,)),
    'oracle/ror/ktm':((0x26d1140,), (0x36ee5b0,0x3e0b0c0,0x426ed10,0x43639d0,0x4396d70,), (0x1d22440,0x22cedc0,0x23b3bb0,0x266adb0,0x2823ed0,0x36ea040,0x3eb5640,0x4359fe0,), (0x24d1620,)),
    'oracle/ror/utl':((0x26cbaf0,), (0x36fe590,0x3e142b0,0x42d4340,0x439eb80,), (0x1d10fa0,0x22c5980,0x23a0500,0x266b210,0x37016d0,0x3e9a790,0x435a870,), (0x24d03e0,)),
    'oracle/ror/roc/kto':((0x26cf620,), (0x36fc3f0,0x3e23370,0x42426b0,0x4367000,0x4381440,), (0x1d27960,0x22c74c0,0x23a3010,0x266fbc0,0x36f1410,0x3e46960,0x4359d70,), (0x24d0dd0,)),
    'oracle/msoe/e':((0x26cc800,), (0x36e97c0,0x3e65670,0x427f590,0x438a320,), (0x1cd8ca0,0x22c5200,0x23b7320,0x36f61e0,0x3e7eb70,0x435f880,), (0x24d2860,)),
    'oracle/lmpe':((0x26d2800,), (0x36f9bd0,0x3e84760,0x42ad290,0x4399f30,), (0x1cd8ca0,0x22c4420,0x23b2e90,0x36ea600,0x3e806c0,0x4359a80,), (0x24d31f0,)),
    'oracle/psro':((0x26c6b90,), (0x36fb3d0,0x3e897e0,0x425fb20,0x4369710,0x43804e0,), (0x1d21c20,0x22c21c0,0x23a7810,0x36e8ce0,0x3e3c070,0x4359090,), ()),
    'oracle/pmpo':((0x26c8680,), (0x37021e0,0x3e65d10,0x42a5a10,0x4369710,0x43878e0,), (0x1ce9540,0x22c21c0,0x23a18b0,0x36f4430,0x3e32150,0x4359090,), ()),
    'oracle/pmep':((0x26c8680,), (0x37021e0,0x3e65d10,0x42a5a10,0x4369710,0x43878e0,), (0x1ce9540,0x22c21c0,0x23a18b0,0x36f4430,0x3e32150,0x4359090,), ()),
    'oracle/mpcg':((0x26ce1c0,), (0x36f4bf0,0x3e7b9b0,0x423c070,0x4364dc0,0x4384f40,), (0x1d24820,0x22c27d0,0x23a7050,0x266a740,0x3703a40,0x3deda30,0x435d080,), (0x24d75a0,)),
    'daily_exchange_scaled_and_raw_vlms':((0x26cb7a0,), (0x36e88a0,0x3e0e720,0x424ac90,0x43856d0,), (0x1d44fb0,0x22c86c0,0x23afff0,0x3703180,0x3e462f0,0x4359350,), (0x24d5580,)),
    'halted_assets':((0x1cb5110,), (), (), ()),
    'override_max_signed_distances_from_oracle':((0x26c9cd0,), (0x36e3d30,0x3e5a790,0x42586a0,0x436ad70,0x43adc90,), (0x1cf11a0,0x22c3fb0,0x23af470,0x36f0fc0,0x3e60900,0x4360ea0,), ()),
    'isolated_external':((0x26c9cd0,), (0x36e3d30,0x3e5a790,0x42586a0,0x436ad70,0x43adc90,), (0x1cf11a0,0x22c3fb0,0x23af470,0x36f0fc0,0x3e60900,0x4360ea0,), ()),
    'isolated_oracle':((0x26c9cd0,), (0x36e3d30,0x3e5a790,0x42586a0,0x436ad70,0x43adc90,), (0x1cf11a0,0x22c3fb0,0x23af470,0x36f0fc0,0x3e60900,0x4360ea0,), ()),
    'moh/Main/asset_to_recent_oi':((0x26c6b90,), (0x36f71b0,0x3de2e50,0x42f8620,0x4369710,0x43804e0,), (0x1cd52f0,0x22c21c0,0x23bab40,0x36e7400,0x3e8d9f0,0x4359090,), ()),
    'moh/Main/override_max_oi_per_second':((0x26c6b90,), (0x36e4b40,0x3e2bcc0,0x424dee0,0x4369710,0x43804e0,), (0x1d0f560,0x22c21c0,0x23a5040,0x36e95a0,0x3e8ee40,0x4359090,), ()),
    'moh/Main/assets_at_open_interest_cap':((0x1cb5110,), (), (), ()),
}


class Sizes(co.Order):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        relative=image.relative()
        self.real=self.real|frozenset(CALLEES)
        self.memory.statics.update({slot:relative[slot] for slot in SLOTS})
        self.step_limit=60_000_000
        self.starts={}
        self.ever=set()

    def entered(self,raw,fill=rt.POISON):
        """Run the reader on `raw`: (the entries of the functions it executed in, refusal text or None)."""
        self.seen=set()
        at,why=self.read(raw,fill)
        out=set()
        for pc in self.seen:
            if pc not in self.starts:
                self.starts[pc]=tuple(self.image.fde(pc))[0]
            if self.starts[pc]==pc:
                out.add(pc)
        return out,at,why


COLLECTIONS=tuple((path,kind,keys) for path,kind,keys in co.COLLECTIONS if kind!=co.LIST)


def shuffled(n):
    """1..n in a fixed order that is not theirs (a multiplicative walk modulo a prime)."""
    prime=next(q for q in range(n+2,4*n+8) if all(q%d for d in range(2,q)))
    out,v=[],1
    while len(out)<n:
        v=v*3%prime if pow(3,(prime-1)//2,prime)!=1 else v*2%prime
        if v<=n and v not in out:
            out.append(v)
        if v==1 and len(out)<n:
            # The walk closed before reaching every number: take the rest from the top down.
            out+= [k for k in range(n,0,-1) if k not in out]
    return out


def keys(sample,n):
    """n keys of the type of `sample`, out of order when n is more than 2."""
    numbers=shuffled(n) if n>1 else [1]
    if n==2:
        numbers=[2,1]
    if isinstance(sample,int):
        return numbers
    if isinstance(sample,str) and sample.startswith("0x"):
        return [co.ADDRESS(k) for k in numbers]
    if isinstance(sample,str):
        return [f"20{20+k//28:02d}-{1+k%12:02d}-{1+k%28:02d}" for k in numbers]
    return [co.P(k,"Spot") for k in numbers]


def cases():
    """(collection, size, input, expected bytes with names)."""
    for path,kind,sample in COLLECTIONS:
        made=lambda ks: cd.pack(el.placed(path,[co.entry(path,k) for k in ks]))
        for n in SIZES:
            ks=keys(sample[0],n)
            require(len({co.rank(k) for k in ks})==n,"distinct keys")
            require(n<3 or ks!=sorted(ks,key=co.rank),"out of order")
            yield "/".join(path),n,made(ks),made(sorted(ks,key=co.rank))


def stages(sets):
    """From the functions entered at each size: first at 2, first at 21, first at 65, gone at 65."""
    new=lambda a,b: sorted(sets[b]-sets[a])
    return [new(1,2),new(20,21),new(64,65),sorted(sets[64]-sets[65])]


def target(cpu,keys_=rt.KEYS,fill=rt.POISON,strict=True):
    lines,wrong,sets=[],[],{}
    for name,n,raw,want in cases():
        cpu.begin()
        cpu.hasher=keys_
        entered,at,why=cpu.entered(raw,fill)
        sets.setdefault(name,{})[n]=entered
        if why is not None:
            outcome,cell,note,fits="refused: "+why,"-","-",False
        else:
            plain,named=cpu.write(at,False),cpu.write(at,True)
            cpu.begin()
            cpu.hasher=keys_
            again=cpu.trip(named,fill)
            cpu.begin()
            cpu.hasher=keys_
            back=cpu.trip(plain,fill)
            fits=named==want and again==(plain,named) and back==(plain,named)
            outcome,cell="read",digest(named)
            note="read again with names and without" if again==back==(plain,named) else "not read again"
        # Everything executed for this input: the reader, the writer and both readings of its output.
        cpu.ever|=cpu.seen
        if not fits:
            wrong.append(f"{name} {n}: {outcome} {note}")
        lines.append("\t".join((name,str(n),digest(raw),str(len(raw)),outcome,cell,note,str(len(entered)))))
    found={name:stages(by) for name,by in sets.items()}
    if strict:
        require(not wrong,"\n".join(wrong[:40]))
        require(found=={name:[list(v) for v in rows] for name,rows in STAGES.items()},"the functions entered at each size")
    return lines,wrong,found


# (address of the changed byte, original, replacement, what the instruction is, collection, size).
# Each is the immediate of a length comparison in a builder; 0x7f moves the threshold past 65.
MUTATIONS=[
    (0x2da3ca0,0x15,0x7f,"0x2da3b70: `cmp r15,0x15`","oracle/psro",21),
    (0x2da3bfe,0x40,0x7f,"0x2da3b70: `cmp r15,0x40`","oracle/psro",65),
    (0x2d9b5d2,0x15,0x7f,"0x2d9b480: `cmp r15,0x15`","oracle/ror/utl",21),
    (0x2d9b530,0x40,0x7f,"0x2d9b480: `cmp r15,0x40`","oracle/ror/utl",65),
    (0x2da6191,0x15,0x7f,"0x2da6060: `cmp r12,0x15`","daily_exchange_scaled_and_raw_vlms",21),
    (0x2da60ee,0x40,0x7f,"0x2da6060: `cmp r12,0x40`","daily_exchange_scaled_and_raw_vlms",65),
    # Not in a builder: in a function first entered at 21, before its call of 0x4359090.
    (0x425fb98,0x40,0x7f,"0x425fb20: `cmp rsi,0x40; jae`","oracle/psro",65),
]


def one(image,name,n,patches=None,keys_=rt.KEYS,fill=rt.POISON):
    """One input: (functions entered, bytes with names or the way the run ended)."""
    raw=next(c[2] for c in cases() if c[0]==name and c[1]==n)
    cpu=Sizes(image,patches)
    cpu.begin()
    cpu.hasher=keys_
    try:
        entered,at,why=cpu.entered(raw,fill)
        return entered,(why if why is not None else cpu.write(at,True))
    except AttributeError:
        return set(),"stopped: call of a function outside the listed ones"
    except ro.STOPS as stop:
        return set(),"stopped: "+" ".join(str(stop).split())[:80]


def controls(image):
    spots=sorted({(row[4],row[5]) for row in MUTATIONS}|{(row[4],row[5]-1) for row in MUTATIONS})
    before={spot:one(image,*spot) for spot in spots}
    require({spot:one(image,*spot,keys_=rt.OTHER_KEYS) for spot in spots}==before,"other hasher keys")
    require({spot:one(image,*spot,fill=0) for spot in spots}==before,"other fill of the record")
    records=[]
    for pc,old,new,note,name,n in MUTATIONS:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        entered,out=one(image,name,n,{pc:new})
        was,same=before[(name,n)]
        require(entered!=was,f"mutation {pc:#x}: same functions")
        below,out_below=one(image,name,n-1,{pc:new})
        require((below,out_below)==before[(name,n-1)],f"mutation {pc:#x}: the size below")
        records.append(dict(at=hex(pc),original=old,replacement=new,instruction=note,collection=name,size=n,
                            no_longer_entered=[hex(v) for v in sorted(was-entered)],
                            entered_instead=[hex(v) for v in sorted(entered-was)],
                            result="the same bytes" if out==same else (out if isinstance(out,str) else "other bytes")))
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
    cpu=Sizes(image)
    lines,_,found=target(cpu)
    body="".join(v+"\n" for v in lines)
    require(all(a in cpu.ever for a in CALLEES),"every listed function entered")
    staged={v for rows in STAGES.values() for row in rows for v in row}
    require(staged<=cpu.real,"staged functions are listed, here or in an earlier packet")
    result=dict(sha256=TARGET,reader=[hex(v) for v in READER],writer=hex(WRITER),
                callees=len(CALLEES),callee_bytes=sum(b-a for a,b in CALLEES.items()),
                callees_sha256=digest("".join(f"{a:#x} {b:#x} {digest(blob(image,a,b-a))}\n"
                                              for a,b in sorted(CALLEES.items())).encode()),
                inputs=len(lines),vectors_sha256=digest(body.encode()),steps=cpu.steps,
                stages={name:[[hex(v) for v in row] for row in rows] for name,rows in found.items()},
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
    print(f"{len(lines)} inputs ({len(COLLECTIONS)} maps and sets at {', '.join(map(str,SIZES))} entries): each read, "
          "written by key, and read again to the same bytes with names and without")
    print("functions the reader enters for the first time, by collection:")
    for name,rows in found.items():
        show=lambda row: " ".join(hex(v) for v in row) or "none"
        print(f"  {name}")
        print(f"    at 2: {show(rows[0])}")
        print(f"    at 21: {show(rows[1])}")
        print(f"    at 65: {show(rows[2])}")
        print(f"    entered at 64, not at 65: {show(rows[3])}")
    print("control: other hasher keys and other fill of record words +0 and +8: same functions, same bytes")
    for row in result["mutations"]:
        print(f"mutation {row['at']} {row['instruction']} -> 0x7f; {row['collection']} at {row['size']}: {row['result']}; "
              f"no longer entered: {' '.join(row['no_longer_entered']) or 'none'}; entered instead: "
              f"{' '.join(row['entered_instead']) or 'none'}; at {row['size']-1}: unchanged")
    print("ok")


if __name__=="__main__":
    main()
