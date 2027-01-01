"""Rebuild the NonZeroU8 MessagePack extension reader and test its NonZeroU32 sibling."""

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
HSE = "RE-002-i3929-harness-same-extent-wave2"
AUDIT = "RE-005-node115-reuse-callee-audit"
READERS = {0x17f8fd0:(101,0x17db620),0x2f7d3e0:(485,0x2f464c0),0x47d06a0:(None,0x47cfb20)}
CONTROLS = {0x17f9370:0x17c1880,0x2f7dc40:0x2f61fe0,0x47d07d0:0x47c2ce0}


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
    for path in sorted(objects.glob("tuple_ext-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k==1 and n in (12,13,24,31,32) and sec:
                data[name] = obj,fn
            if k!=2 or not sec or not n:
                continue
            if n not in (291,115,705,16,154,25) or ("serde_core" not in name and "rmp_serde" not in name):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links
    return methods,data


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    pinned(HERE/"probe/Cargo.toml","ce5d3955afa667f6fe90aecec93e6708c97a51b38bd49f58720aad16df090958")
    pinned(HERE/"probe/Cargo.lock","a34844458e710d7dec187484d8afedd541fe59d3f283c5a4cc99b326317205f0")
    pinned(HERE/"probe/src/main.rs","3eab1aa3e4c84a343f5d46ed22705da637fd811ae2e2ee7ea615d1c3d58c2a86")
    old = json.loads(pinned(base/HSE/"census.json",
        "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))["records"]
    archive = pinned(base/HSE/"bodies.bin",
        "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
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


    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    elf.operand = lambda start,p:slots.get(address(start,p),address(start,p))
    methods,data = collect(base,objects)
    starts = sorted(v for v,e in frames.items() if e==v+291)
    require(len(starts)==127,"all 291-byte FDEs")
    domains = {}
    trials = {}
    roots = {}
    for name,(body,links) in methods.items():
        if len(body)!=291 or "ExtDeserializer" not in name:
            continue
        symbol = demangle(name)
        width, = [w for w in (8,32) if f"NonZero<u{w}>" in symbol]
        require("NonZeroVisitor" in symbol and width not in roots,"distinct visitor symbol")
        require([(p,k,a) for p,k,a,s in links]==[(p,k,-4) for p,k in
                ((126,2),(170,4),(206,2),(228,9),(250,2),(262,2),(275,4))]
                and all(body[p:p+4]==bytes(4) for p,k,a,s in links),"seven compiler fields")
        scores = {v:compare(body,read(".text",v,291),fields(links)) for v in starts}
        hits = [v for v in starts if scores[v]["relocation_qualified"]]
        require(hits==list(READERS if width==8 else CONTROLS),"template disambiguation")
        domains[width] = dict(symbol=symbol,source_sha256=digest(body),matches=hits,
                              raw_equal_bytes=[scores[v]["raw_equal_bytes"] for v in starts])
        trials[width] = scores
        roots[width] = name
    require(set(roots)=={8,32},"two compiler controls")

    def witness(dst,name):
        code,links = methods[name]
        require(frames[dst]==dst+len(code),"callee extent")
        target = read(".text",dst,len(code))
        result = compare(code,target,fields(links))
        require(result["relocation_qualified"],"callee mismatch "+hex(dst))
        return dict(start=dst,end=frames[dst],symbol=demangle(name),comparison=result,
                    source_sha256=digest(code),target_sha256=digest(target))

    def blob(name):
        obj,s = data[name]
        return obj.symbol_bytes(s)

    rows,controls,peers = [],[],[]
    for v in sorted(set(READERS)|set(CONTROLS)):
        width = 8 if v in READERS else 32
        code,links = methods[roots[width]]
        rel = fields(links)
        target = read(".text",v,291)
        result,wrong = trials[width][v],trials[40-width][v]
        require(not wrong["relocation_qualified"] and result["raw_equal_bytes"]==265 and
                result["equal_non_relocation_bytes"]==263 and not result["raw_equal"],
                "typed control and raw comparison")
        refs = {p:s[0] for p,k,a,s in links}
        descriptor = address(v,126)
        obj,s = data[refs[126]]
        (p,k,a,msg), = obj.rels(s[2])
        require((p,k,a)==(0,1,0) and obj.symbol_bytes(msg)==b"failed to fill whole buffer" and
                read(".rodata",slots[descriptor],27)==obj.symbol_bytes(msg) and
                read(".data.rel.ro",descriptor,24)==blob(refs[126])==struct.pack("<QQQ",0,27,37),
                "short read message")
        literal = address(v,262)
        require(read(".rodata",literal,31)==blob(refs[262])==
                b"\x0finvalid value: \xc0\x0b, expected \xc0\0","invalid value literal")
        table = address(v,206)
        obj,s = data[refs[206]]
        (p,k,a,formatter), = obj.rels(s[2])
        fmt = slots[table+24]
        require((p,k,a)==(24,1,0) and read(".data.rel.ro",table,32)==blob(refs[206])==
                struct.pack("<QQQQ",0,0,1,0),"Expected vtable")
        fmt_check = witness(fmt,formatter[0])
        (p,k,a,text), = methods[formatter[0]][1]
        words = f"a nonzero u{width}"
        require((p,k,a)==(14,2,-4) and read(".rodata",address(fmt,14),len(words))==
                blob(text[0])==words.encode(),"formatter literal")
        visit = call(v,170)
        require(address(visit,36)==table,"second Expected reference")
        witnesses = [witness(dest,refs[off]) for off,dest in
                     ((170,visit),(228,slots[address(v,228)]),(250,address(v,250)),(275,call(v,275)))]
        require([w["end"]-w["start"] for w in witnesses]==[115,705,16,154],"callee extents")
        canonical = domains[width]["matches"][0]
        for field in rel:
            p = field["offset"]
            if p not in (170,228,250,275):
                continue
            detail = audit["site"](elf,v,canonical,field,demangle(refs[p]))
            require(detail["result"] in ("same-address","identical-body","displacement-only"),
                    "peer destinations")
            peers.append(dict(start=v,canonical=canonical,**detail))
        row = dict(start=v,end=v+291,symbol=domains[width]["symbol"],source_body_sha256=digest(code),
                   target_body_sha256=digest(target),relocations=rel,comparison=result,
                   wrong_width=wrong,formatter=fmt_check,expected_table=table,expected_literal=words,
                   witnesses=witnesses,short_read_descriptor=descriptor,error_literal=literal)
        if width==32:
            caller = CONTROLS[v]
            require(frames[caller]==caller+759 and call(caller,679)==v,"control caller")
            controls.append(dict(row,caller=caller,caller_field=679))
            continue
        index,caller = READERS[v]
        label = b"tuple struct MaxLeverage with 1 element"
        at = address(caller,719)
        require(frames[caller]==caller+819 and call(caller,690)==v and
                read(".data.rel.ro",at,16)==struct.pack("<QQ",0,len(label)) and
                read(".rodata",slots[at],len(label))==label and
                all(address(caller,p)==descriptor for p in (175,213,404)) and
                slots[address(caller,298)]==0x3413520,"MaxLeverage caller")
        row.update(caller=caller,caller_field=690,caller_descriptor=at,source_offset=0,phase=2,
                   dependency="vendored-crates",previous_index=index)
        if index is None:
            row["id"] = "node115-rmp-nonzero-byte-ext-47d06a0"
        else:
            prev = old[index]
            off = prev["source_offset"]
            before = archive[off:off+291]
            prior = compare(before,target,rel)
            require(prev["start"]==v and prev["end"]==v+291 and prev["relocations"]==rel and
                    prev["target_body_sha256"]==digest(target) and prev["source_body_sha256"]==digest(before)
                    and prior["raw_equal_bytes"]==264 and prior["non_relocation_difference_offsets"]==[89],
                    "historical near miss")
            row.update(id=prev["id"],previous_sha256=digest(before),previous_comparison=prior)
        rows.append(row)
        skip = {p+i for p,k,a,s in links for i in range(4)}
        for i in range(291):
            if i in skip:
                continue
            bad = bytearray(code)
            bad[i] ^= 1
            require(not compare(bytes(bad),target,rel)["relocation_qualified"],"corruption")
        for i in range(len(rel)):
            require(not compare(code,target,rel[:i]+rel[i+1:])["relocation_qualified"],"missing field")
        for u in (v-1,v+1):
            require(not compare(code,read(".text",u,291),rel)["relocation_qualified"],"shifted start")
    require(len(peers)==24 and len(rows)==len(controls)==3,"audit totals")
    body = methods[roots[8]][0]
    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=rows,controls=controls,
                  peer_checks=peers,domain=starts,domains=domains)
    print("node #115",TARGET,"2 symbols, 127 FDEs, 3 u8 and 3 u32 matches")
    print("795/873 raw, 789/789 literals, 21 unresolved fields, 2 previous and 1 new")
    print("6 callers, 6 formatting paths, 24 peer checks")
    print("Rejected 789 corruptions, 21 omitted fields, 6 shifts, 6 wrong widths")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),
            "bodies.bin":body}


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
