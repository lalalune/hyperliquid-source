"""Compare Serde visitors for FeeTrial and Position against complete #115 extents."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = HERE.parent/"RE-002-node115-rmp-fee-position-numbers"
HSE = "RE-002-i3929-harness-same-extent-wave"
TUPLE = "RE-008-alt-exchange-book-multi"
AUDIT = "RE-005-node115-reuse-callee-audit"
NEW = {0x54550c0,0x5458240,0x545cda0}
TABLES = {
    "FeeTrial": [(0x643be58,0x292dc50),(0x6475158,0x3c4d2b0),(0x64a8e58,0x5616a70)],
    "Position": [(0x644fa98,0x2d4a420),(0x6489800,0x44dc730),(0x64bb6e8,0x5b090f0)]
}
CALLERS = {
    "FeeTrial": {"bytes":(3094,3936),"newtype_struct":(3531,),"str":(4581,)},
    "Position": {"bytes":(4180,4475),"newtype_struct":(3796,),"str":(4330,)}
}


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def demangle(name):
    raw = subprocess.check_output(["c++filt","-s","rust",name]).decode().strip()
    raw = re.sub(r"\.llvm\.\d+$","",raw)
    # Ignore the Rust crate disambiguator, as in the original census.
    return re.sub(r"\[[0-9a-f]+\]","",raw)


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def collect(base,objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    data = {}
    for path in sorted(objects.glob("rmp_fee_trials-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k==1 and n==30 and sec:
                data[name] = obj.symbol_bytes(fn)
            if k!=2 or not sec or not n:
                continue
            if not (("FeeTrial" in name or "Position" in name) and (n==25 or 110<=n<=130)
                    or (n in (16,154,705) and ("serde_core" in name or "rmp_serde" in name))):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links,obj,sec
    return methods,data


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    pinned(PRIOR/"rebuild.py","6f85de1fe09d8909811ee7365b037a92fa8650811865d0bc709af0cd045d457a")
    prior = runpy.run_path(str(PRIOR/"rebuild.py"))
    replay = prior["generate"](base,objects)
    require(replay["comparison.json"]==pinned(PRIOR/"comparison.json",
            "30a8113dea375e9f587684ea68e13981e345632d9592802dffbadfc7866f779f"),"reader evidence")
    scopes = json.loads(replay["comparison.json"])["records"]
    readers = {r["label"]:r for r in scopes}
    historical = {}
    for phase,meta,blob in [
            (2,"41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
             "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0"),
            (3,"9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8",
             "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")]:
        directory = base/(HSE+str(phase))
        archive = pinned(directory/"bodies.bin",blob)
        for ix,r in enumerate(json.loads(pinned(directory/"census.json",meta))["records"]):
            off = r["source_offset"]
            historical[r["start"]] = phase,ix,r,archive[off:off+r["bytes"]]
    image = pinned(root/"artifacts/node/115/hl-node",TARGET)
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"]==".text"}

    def read(section,v,n):
        s = parts[section]
        d = v-s["address"]
        require(0<=d<=s["size"]-n,"ELF bounds")
        start = s["offset"]+d
        return image[start:start+n]

    def address(v,p):
        return v+p+4+struct.unpack("<i",read(".text",v+p,4))[0]

    def call(v,p):
        require(read(".text",v+p-1,1)==b"\xe8", "direct call")
        return address(v,p)

    s = parts[".rela.dyn"]
    relas = struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
    slots = {p:a for p,k,a in relas if k == 8}



    methods,data = collect(base,objects)
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    elf.operand = lambda v,p:slots.get(address(v,p),address(v,p))
    caller = 0x18224d0
    earlier = json.loads(pinned(base/TUPLE/"census.json",
              "0865f06cd6f4f834480d8feefdb9602b4352f5a1a26481c8c77a207ca014b2f9"))["windows"][40]
    offset = earlier["offset"]
    raw = pinned(base/TUPLE/"bodies.bin",
             "9479c96511912f3b0beda0efd756d953e7926b3bd0829e036528c1c69ff5570e")[offset:offset+345]
    links = [dict(offset=f["offset"],kind=f["type"],addend=f["addend"],width=4)
             for f in earlier["relocations"]]
    target = read(".text",caller,345)
    require(earlier["start"]==caller and frames[caller]==earlier["end"]==caller+345 and
            earlier["body_sha256"]==digest(raw) and earlier["target_body_sha256"]==digest(target)
            and compare(raw,target,links)["relocation_qualified"] and
            "TupleVisitor<alt_state_decode::exch::Perp, alt_state_decode::exch::Position>" in earlier["symbol"]
            and "slice::iter::Iter<u8>" in earlier["symbol"] and
            any(f["offset"]==212 and f["kind"]==4 for f in links) and
            call(caller,212)==0x2d1b1a0,"Position byte input")

    def witness(v,key):
        code,edges,_,_ = methods[key]
        target = read(".text",v,len(code))
        score = compare(code,target,fields(edges))
        require(frames[v]==v+len(code) and score["relocation_qualified"],"helper "+hex(v))
        return dict(start=v,end=frames[v],symbol=demangle(key),source_sha256=digest(code),
                    target_sha256=digest(target),comparison=score)

    roots = {}
    for key,(body,links,obj,_) in methods.items():
        if not (110<=len(body)<=130) or "visit_" not in key:
            continue
        name = demangle(key)
        if "::__Visitor as serde_core::de::Visitor>::visit_" not in name:
            continue
        label, = [s for s in TABLES if "rmp_fee_trials::"+s+" as " in name]
        kind = name.split(">::visit_")[-1].split("::")[0]
        if label=="Position" and kind not in ("bytes","newtype_struct","str","u8"):
            continue
        if kind not in ("bytes","newtype_struct","str","u8","bool","unit","i8","f32","f64",
                        "i16","i32","i64","u16","u32","u64"):
            continue
        require((label,kind) not in roots,"unique source")
        roots[label,kind] = key
    require(len(roots)==19,"19 compiler specializations")
    rows,helpers,peers,domains = [],{},[],[]
    produced = b""
    extents = {}
    for (label,kind),key in sorted(roots.items()):
        b,links,obj,_ = methods[key]
        n = len(b)
        fields_here = fields(links)
        require([k for p,k,a,s in links]==[2,9,2,2,4] and
                all(a==-4 and b[p:p+4]==bytes(4) for p,k,a,s in links),"unlinked operands")
        scope = readers[label]
        incoming = {}
        if kind in CALLERS[label]:
            for source in scope["callers"]:
                for p in CALLERS[label][kind]:
                    a = call(source,p)
                    incoming.setdefault(a,[]).append([source,p])
        else:
            for visit in scope["visits"]:
                if visit["symbol"]==demangle(key):
                    incoming.setdefault(visit["callee"],[]).append([scope["start"],visit["offset"]])
            if label=="Position":
                incoming[call(caller,212)] = [[caller,212]]
        require(len(incoming)==(3 if kind in CALLERS[label] else 1+(label=="Position")),
                "typed callers "+label+" "+kind)
        if n not in extents:
            extents[n] = sorted(v for v,u in frames.items() if u-v==n)
        scores = {v:compare(b,read(".text",v,n),fields_here) for v in extents[n]}
        hits = [v for v,c in scores.items() if c["relocation_qualified"]]
        require(set(incoming)<=set(hits) and len(hits)==(4 if (label,kind)==("Position","u8")
                                                         else len(incoming)),"all matching FDEs")
        domains.append(dict(symbol=demangle(key),source_sha256=digest(b),length=n,hits=hits,
                            scores=[[c["raw_equal_bytes"],len(c["non_relocation_difference_offsets"])]
                                    for c in scores.values()]))
        if label=="Position":
            if kind=="u8":
                require(set(hits)=={0x2d1b1a0,0x43f8c70,0x448b390,0x5aef770},"Position controls")
        canonical = hits[0]
        for v in hits:
            if v not in historical and v not in NEW:
                continue
            require(v in incoming,"caller required")
            target = read(".text",v,n)
            score = scores[v]
            require(not score["raw_equal"] and score["equal_non_relocation_bytes"]==n-20,"raw gap")
            at = [address(v,p) for p,k,a,s in links]
            at[1] = slots[at[1]]
            expected_table = (scope["expected"] if kind not in CALLERS[label]
                              else TABLES[label][scope["callers"].index(incoming[v][0][0])][0])
            if v==0x2d1b1a0:
                expected_table = TABLES[label][0][0]
            region = [table for table,_ in TABLES[label]].index(expected_table)
            expected = [expected_table,0x5c4f380,(0x2d49fb0,0x452a050,0x57a6f70)[region],
                        0x44f07a,(0x18be120,0x3046740,0x4892290)[region]]
            require(at==expected,"caller-specific destinations")
            for i,(p,k,a,s) in enumerate(links):
                changed = bytearray(target)
                changed[p] ^= 1
                value = v+p+4+struct.unpack_from("<i",changed,p)[0]
                if k==9:
                    value = slots.get(value)
                require(compare(b,changed,fields_here)["relocation_qualified"] and value!=expected[i],
                        "corrupt relocation must fail the address check")
            symbols = [s for p,k,a,s in links]
            table = at[0]
            fmt = slots[table+24]
            require((table,fmt) in TABLES[label] and
                    read(".data.rel.ro",table,32)==obj.symbol_bytes(symbols[0])==struct.pack("<QQQQ",0,0,1,0),
                    "Expected table")
            (p,k,a,formatter), = obj.rels(symbols[0][2])
            require((p,k,a)==(24,1,0) and label in formatter[0],"formatter edge")
            helpers[fmt] = witness(fmt,formatter[0])
            _,edges,fobj,_ = methods[formatter[0]]
            (p,k,a,lit), = edges
            require((p,k,a)==(14,2,-4) and read(".rodata",address(fmt,p),15)==
                    fobj.section(lit[2])==("struct "+label).encode(),"Expected type")
            require(at[3]==0x44f07a and read(".rodata",at[3],30)==data[symbols[3][0]]==
                    b"\x0einvalid type: \xc0\x0b, expected \xc0\0","error format")
            require([frames[at[i]]-at[i] for i in (1,2,4)]==[705,16,154] and
                    call(v,links[4][0])==at[4],"helper roles")
            for i in (1,2,4):
                name = symbols[i][0]
                helpers[at[i]] = witness(at[i],name)
                if canonical!=v:
                    detail = audit["site"](elf,v,canonical,fields_here[i],demangle(name))
                    require(detail["result"] in ("same-address","identical-body","displacement-only"),
                            "alternate call")
                    peers.append(dict(start=v,canonical=canonical,**detail))
            row = dict(start=v,end=v+n,source_symbol=demangle(key),source_offset=len(produced),
                       target_body_sha256=digest(target),source_body_sha256=digest(b),label=label,
                       method=kind,comparison=score,relocations=fields_here,callers=incoming[v],
                       destinations=at,formatter=fmt)
            if v in NEW:
                require(v not in historical,"new extent")
                row.update(id=f"node115-serde-fee-trial-{v:x}",previous_index=None)
            else:
                phase,ix,r,orig = historical[v]
                require(r["target_body_sha256"]==digest(target) and r["source_body_sha256"]==digest(orig)
                        and r["end"]==frames[v] and r["relocations"]==fields_here,"archived identity")
                previous = compare(orig,target,r["relocations"])
                require(not previous["relocation_qualified"] and
                        previous["raw_equal_bytes"]<score["raw_equal_bytes"],"improves original")
                row.update(id=r["id"],phase=phase,previous_index=ix,previous_comparison=previous,
                           previous_sha256=digest(orig),previous_symbol=r["source_symbol"])
            rows.append(row)
            produced += b
            skip = {p+i for p,k,a,s in links for i in range(4)}
            for i in range(n):
                if i not in skip:
                    bad = bytearray(b)
                    bad[i] ^= 1
                    require(not compare(bytes(bad),target,fields_here)["relocation_qualified"],"corruption")
            for i in range(5):
                require(not compare(b,target,fields_here[:i]+fields_here[i+1:])["relocation_qualified"],
                        "omitted operand")
            for t in (v-1,v+1):
                require(not compare(b,read(".text",t,n),fields_here)["relocation_qualified"],"shift")
    old_rows = [r for r in rows if r["previous_index"] is not None]
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in rows)
    require(len(rows)==25 and len(old_rows)==22 and sum(r["previous_comparison"]["raw_equal_bytes"]
            for r in old_rows)==2155 and sum(r["comparison"]["raw_equal_bytes"] for r in old_rows)==2209
            and len(produced)==2982,"totals")
    report = dict(target_sha256=TARGET,source_sha256=digest(produced),records=rows,helper_checks=helpers,
                  peer_checks=peers,extents=extents,domains=domains)
    print("node #115",TARGET,"19 source visitors, 22 prior HSE rows, 3 new FeeTrial visitors")
    print("2155 to 2209 raw on prior rows,",raw,"of 2982 total, 2482/2482 literals, 125 unresolved fields")
    print(len(helpers),"independent helper checks,",len(peers),"peer checks")
    print("Rejected 2482 corruptions, 125 changed operands, 125 missing fields, 50 shifts")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),
            "bodies.bin":produced}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()
