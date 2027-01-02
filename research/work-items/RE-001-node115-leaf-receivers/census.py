"""Static node #115 ABCI leaf vtable forwarders. Run at repository root."""
import argparse
from collections import defaultdict, Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-abci-receiver-"
sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-002-node115-json-l1map-pair-seq")]
def require(ok, message):
    if not ok:
        raise ValueError(message)
from byte_progress import compare, load_registry
import unwind_compare_115 as unwind

# Object extraction and registration adapted from RE-001-node115-abci-leaf-forwarders (MIT).
PRIOR = ITEMS / "RE-001-node115-abci-leaf-forwarders"
CONSTRUCTORS = {0x14193f0, 0x14196d0, 0x1419a60, 0x1419df0, 0x141a020}
DONE = 0x3d25bf0
ROLES = {
    0x141b610:"text", 0x141bed0:"label", 0x141b8a0:"pair", 0x141b7c0:"words", 0x141bc20:"words",
    0x2707db0:"empty", 0x2cf1260:"empty", DONE:"done", 0x4303b90:"text", 0x43ce3f0:"text",
    0x4507070:"text", 0x459c980:"text", 0x459ca50:"label", 0x586a160:"empty",
}


def sha(b):
    return sha256(b).hexdigest()


def models(obj):
    """Recover the two methods from each actual trait object, including aliases."""
    tables = {}
    for i in obj.rela:
        raw = obj.section(i)
        if not obj.section_name(i).startswith(".data.rel.ro.") or len(raw) != 40:
            continue
        rels = obj.relocations(i)
        require(set(rels) in ({24, 32}, {0, 24, 32}), "object table")
        methods = {}
        for field in (24, 32):
            k, idx, add = rels[field]
            p, typ, sc, off, size = obj.syms[idx]
            name = obj.text(p)
            if typ == 3 and field == 24:
                name = obj.section_name(sc)
                if not ("Done" in name and "5visit" in name and (k,add,off)==(1,0,0)):
                    raise AssertionError()
                (_, section, start, length), = [v for v in obj.functions() if v[1]==sc]
                if not ((start,length)==(0,3) and not obj.relocations(sc)):
                    raise AssertionError()
                methods[field] = dict(name=name, callee="done", section=sc, code=obj.section(sc).hex())
                continue
            require((k, add, typ, off, size) == (1, 0, 2, 0, 6), "method extent")
            body, spans = obj.body(sc, off, size)
            (at, (kind, callee, a)), = obj.relocations(sc).items()
            s, _, defined, _, _ = obj.syms[callee]
            symbol = obj.text(s)
            require((at, kind, a, defined) == (2, 9, -4, 0) and spans == ((2, 4),), "GOTPCREL")
            require(("5fresh" in name and "11constructor4leaf" in symbol) if field == 32
                    else "5visit" in name, "method role")
            methods[field] = dict(name=name, callee=symbol, section=sc, code=body.hex(),
                                  relocation=dict(offset=at, kind=kind, addend=a, width=4))
        writer = methods[24]["callee"]
        require(writer not in tables, "ambiguous writer")
        tables[writer] = dict(header=raw[:24].hex(), drop=0 in rels, methods=methods)
    require(len(tables) == 17, "table count")
    return tables


def slot(a, raw):
    require(len(raw) == 6 and raw[:2] == b"\xff\x25", "indirect tail jump")
    return a + 6 + struct.unpack_from("<i", raw, 2)[0]


def historical_delta(records, bodies_sha, census_sha):
    src, ev = REL + "/bodies.bin", REL + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        require(r["comparison"]["relocation_qualified"], "qualified")
        label = ("zero-size terminal visitor" if a == DONE else
                 "leaf " + r["role"] + " forwarder to " + r["destination"])
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="abci", target="node115",
            start=a, end=r["end"], label=f"ABCI {label} ({a:#x})", evidence=ev,
            target_body_sha256=r["target_body_sha256"], source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE, matching STT_FUNC and CFI, descriptor or caller and slot checked",
            source=dict(path=src, offset=r["source_offset"], length=r["end"]-a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
        if not r["relocations"]:
            del windows[-1]["relocations"]
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def analyze(blob,index):
    from compare import Target, SHA
    if not (__debug__):
        raise AssertionError()
    obj = unwind.Object(blob)
    tables = models(obj)
    t = Target()
    if not (sha(t.b)==SHA):
        raise AssertionError()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    registry=load_registry(index)
    digest=sha(json.dumps(registry,sort_keys=True,separators=(',',':')).encode())
    if not (digest=='7673dc95fd7dcfd2b3056d8221574ed344d47973c64e245ba23364281db12c49'):
        raise AssertionError()
    print("node 115",SHA,"registry",digest)
    rows={r['start']:r for r in registry['windows'] if r['target']=='node115'}
    def inside(name,p,n):
        sec=image.secs[name]
        return sec['address']<=p and p+n<=sec['address']+sec['size']
    slots=defaultdict(list)
    for s,(k,sym,a) in t.rela.items():
        if (k,sym)==(8,0) and a in t.fde:
            slots[a].append(s)
    def relative(p):
        k,sym,v=t.rela[p]
        if not ((k,sym)==(8,0) and v in t.fde):
            raise AssertionError()
        return v
    def resolve(a):
        if t.fde[a]!=a+6:
            return a
        got=slot(a,t.read(a,6))
        if not (inside('.got',got,8)):
            raise AssertionError()
        return relative(got)
    jumps={a:slot(a,t.read(a,6)) for a,end in t.fde.items()
           if end-a==6 and t.read(a,2)==b'\xff\x25'}
    forward={a for a,s in jumps.items() if t.rela.get(s,(None,))[0:2]==(8,0)
             and t.rela[s][2] in CONSTRUCTORS}
    if not (all(resolve(a) in CONSTRUCTORS for a in forward)):
        raise AssertionError()
    initial=json.loads((PRIOR/'census.json').read_bytes())
    buf=json.loads((ITEMS/'RE-001-node115-abci-buffered-leaves/census.json').read_bytes())
    if not (initial['target_sha256']==buf.get('sha256',buf.get('target_sha256'))==SHA):
        raise AssertionError()
    roles={r['start']:r['symbol'] for r in buf['records']} | ROLES
    desc, uses, ignored = {},defaultdict(list),[]
    for fresh in sorted(CONSTRUCTORS|forward):
        for s in sorted(slots[fresh]):
            if inside('.got',s,8):
                ignored.append((hex(s),'GOT',hex(fresh)))
                continue
            d=s-32
            if not (inside('.data.rel.ro',d,40)):
                raise AssertionError()
            visit=relative(d+24)
            if fresh in rows and visit in rows:
                continue
            writer=resolve(visit)
            role=roles[writer]
            model=tables[role]
            head=t.read(d,24)
            if not (head==bytes.fromhex(model['header']) and d+8 not in t.rela and d+16 not in t.rela):
                raise AssertionError()
            if not ((d in t.rela)==model['drop']):
                raise AssertionError()
            drop=relative(d) if d in t.rela else None
            if not (not drop or rows[drop].get('dependency')):
                raise AssertionError()
            for i in (8,16):
                bad=bytearray(head)
                bad[i]^=1
                if not (bad!=bytes.fromhex(model['header'])):
                    raise AssertionError()
            desc[hex(d)]=dict(header=head.hex(),model=role,drop=hex(drop) if drop else None,
                visit=hex(visit),fresh=hex(fresh),writer=hex(writer),constructor=hex(resolve(fresh)))
            for field,a in ((24,visit),(32,fresh)):
                if a not in rows:
                    if not (a in jumps or a==DONE):
                        raise AssertionError()
                    uses[a].append((field,d,role))
    # Reject a partial descriptor census, including omitted aliases.
    # The remaining callers use a direct or GOT call pair instead of a
    # descriptor. Decode from each FDE start so interior byte hits cannot pass.
    import capstone
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    callers={}
    for parent,first,second,fresh,visit,writer,name in (
        (0x15b3fd0,0x15b4023,0x15b4040,0x141bcf0,0x141bd00,0x141bd00,"word"),
        (0x15d1540,0x15d158f,0x15d15ac,0x156f390,0x156f3a0,0x141b1e0,"packed_time"),
        (0x5106b40,0x5106bb8,0x5106bd5,0x57ba3f0,0x4d3f7f0,0x4d3f7f0,"empty")):
        extent=t.fde[parent]
        body=t.read(parent,extent-parent)
        if not (sha(body)==rows[parent]['target_body_sha256'] and rows[parent]['end']==extent):
            raise AssertionError()
        ins={v.address:v for v in md.disasm(body,parent)}
        if not (sum(v.size for v in ins.values())==len(body)):
            raise AssertionError()
        if not ([i for i,v in ins.items() if first<=i<=second and v.mnemonic=='call']==[first,second]):
            raise AssertionError()
        if not (resolve(fresh)==0x141a020 and resolve(visit)==writer):
            raise AssertionError()
        calls=[]
        for pc,a,field in ((first,fresh,32),(second,visit,24)):
            v=ins[pc]
            raw=bytes(v.bytes)
            if not ((v.size==5 and raw[0]==232) or (v.size==6 and raw[:2]==bytes.fromhex("ff15"))):
                raise AssertionError()
            dst=pc+v.size+int.from_bytes(raw[-4:],"little",signed=True)
            if not ((dst if v.size==5 else relative(dst))==a):
                raise AssertionError()
            calls.append([pc,raw.hex(),dst,a])
            if a in jumps:
                if not (a not in rows and not uses[a]):
                    raise AssertionError()
                uses[a].append((field,None,name))
        callers[hex(parent)]=dict(end=extent,model=name,calls=calls,writer=writer,
            pair=t.read(first,second+ins[second].size-first).hex())
    records=[]
    bodies=bytearray()
    for a,paths in sorted(uses.items()):
        field,={v[0] for v in paths}
        refs=sorted(slots[a])
        ds=sorted(d for _,d,_ in paths if d is not None)
        if not ([s-field for s in refs if not inside('.got',s,8)]==ds):
            raise AssertionError()
        n=t.fde[a]-a
        raw=t.read(a,n)
        target=image.frame(a)
        if not (not target['lsda']):
            raise AssertionError()
        names=set()
        for _,d,role in paths:
            method=tables[role]['methods'][field]
            names.add(method['name'])
            code=bytes.fromhex(method['code'])
            if not (len(code)==n):
                raise AssertionError()
            masks=[method['relocation']] if a!=DONE else []
            metrics=compare(code,raw,masks)
            if not (metrics['relocation_qualified']):
                raise AssertionError()
            frame=obj.frame(method['section'],0)
            if not (unwind.cause(frame,target)=='equal'):
                raise AssertionError()
            if not (unwind.cause(dict(frame,range=n-1),target)=='range'):
                raise AssertionError()
            if not ((field==32)==('11constructor4leaf' in method['callee'])):
                raise AssertionError()
            dest=resolve(a)
            if field==32:
                if not (dest in CONSTRUCTORS):
                    raise AssertionError()
            else:
                if not (roles[dest]==method['callee']):
                    raise AssertionError()
        for i in range(n):
            bad=bytearray(raw)
            bad[i]^=1
            passes=compare(code,bad,masks)['relocation_qualified']
            if not ((not passes) if i<2 or a==DONE else passes and slot(a,bad)!=jumps[a]):
                raise AssertionError()
        if code not in bodies:
            bodies.extend(code)
        record=dict(start=a,end=a+n,field=field,role="leaf" if field==32 else role,
            target_hex=raw.hex(),target_body_sha256=sha(raw),source_body_sha256=sha(code),
            source_offset=bodies.index(code),comparison=metrics,relocations=masks,
            incoming=list(map(hex,refs)),descriptors=list(map(hex,ds)),symbols=sorted(names),
            cie=target['cie'].hex(),cfa=target['cfa'].hex(),object_cfa=frame['cfa'].hex())
        if a!=DONE:
            record.update(got=hex(jumps[a]),destination=hex(dest))
        records.append(record)
    holds={hex(a):list(map(hex,sorted(slots[a]))) for a in sorted(forward-uses.keys()-rows.keys())}
    if not (not holds):
        raise AssertionError()
    if not (len(records)==78 and len(desc)==245 and len(forward)==64):
        raise AssertionError()
    print("constructor jumps",len(forward),"prior",len(forward&rows.keys()),"held",holds)
    print("descriptors",len(desc),"new",len(records),"slots",sum(len(r['incoming']) for r in records))
    print("fields",sorted(Counter(r['field'] for r in records).items()))
    print("bytes raw fixed",*[sum(r['comparison'][k] for r in records)
              for k in ("bytes","raw_equal_bytes","non_relocation_bytes")])
    for r in records:
        print(hex(r['start']),hex(r['end']),r['role'],r.get('got','-'),r.get('destination','-'),len(r['descriptors']))
    return bytes(bodies),dict(target_sha256=SHA,registry=digest,object_sha256=sha(blob),models=tables,
        descriptors=desc,callers=callers,records=records,held=holds,constructor_got=ignored)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("first","second","index"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    blob=(args.first/'extra/extra.o').read_bytes()
    if not (blob==(args.second/'extra/extra.o').read_bytes()):
        raise AssertionError()
    bodies,doc=analyze(blob,args.index)
    for name,b in (("bodies.bin",bodies),("census.json",(json.dumps(doc,sort_keys=True,indent=2)+'\n').encode())):
        if args.write:
            (HERE/name).write_bytes(b)
        if not ((HERE/name).read_bytes()==b):
            raise AssertionError()


def build_delta(records, bodies_sha, census_sha):
    delta = historical_delta(records, bodies_sha, census_sha)
    delta["windows"] = [w for w in delta["windows"] if w["start"] == DONE]
    require(len(delta["windows"]) == 1, "unexpected receiver delta")
    return delta
