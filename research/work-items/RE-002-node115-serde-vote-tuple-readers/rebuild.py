"""Identify the Serde tuple visitors used in the two hash vote tracker families."""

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
VOTES = "RE-008-alt-global-votes"
HSE = "RE-002-i3929-harness-same-extent-census"
AUDIT = "RE-005-node115-reuse-callee-audit"
# HSE1 index (or a previously matched control), caller, two sibling call offsets.
SITES = {
    0x1817250:(851,0x1a11880,3547,88),
    0x1817760:(852,0x1a10da0,563,310),
    0x181ba90:(853,0x1a7eaf0,563,310),
    0x1822880:(854,0x1aa7a00,2445,88),
    0x2f9a570:(1350,0x313e0d0,560,310),
    0x2f9a6e0:(1351,0x306a520,3653,89),
    0x2f9bff0:(1352,0x31eaed0,2395,89),
    0x2fa6420:(1353,0x3102b90,560,310),
    0x47ec640:(None,0x4bec580,3646,89),
    0x47fb600:(None,0x4c00430,2384,89),
    0x47fbb60:(None,0x4be86f0,563,310),
    0x47fc6f0:(None,0x4b0a060,563,310),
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
    # Ignore the Rust crate disambiguator, as in the original census.
    return re.sub(r"\[[0-9a-f]+\]","",raw)


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def collect(base,objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    data = {}
    for path in sorted(objects.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k==1 and n==24 and sec:
                data[name] = obj,fn
            if k!=2 or not sec or not n:
                continue
            if n not in (355,382,2779,3068,93,131):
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
    manifest = pinned(base/VOTES/"MANIFEST.sha256",
                      "2d37d6d6a76151ff065a75b1ce1e55a812c1c15f02d766d090defe1384991b71")
    for line in manifest.decode().splitlines():
        h,path = line.split("  ")
        pinned(base/VOTES/path,h)
    old = json.loads(pinned(base/HSE/"census.json",
        "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))["records"]
    archive = pinned(base/HSE/"bodies.bin",
        "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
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
    candidates = {}
    offsets = {}
    bodies = bytearray()
    domains = {}
    rows,controls,peers = [],[],[]
    # Both source probes produce identical bytes within each extent. Keep distinct symbols.
    for name,(body,links) in methods.items():
        n = len(body)
        if n not in (355,382) or "TupleVisitor" not in name:
            continue
        symbol = demangle(name)
        if "SeqDeserializer" not in symbol or "TupleVisitor<u64," not in symbol:
            continue
        if not any(t in symbol for t in ("HashHardQuorum","UniqueKeyState")):
            continue
        require(all(body[p:p+4]==bytes(4) and a==-4 and k in (2,4,9)
                    for p,k,a,s in links) and len(links)==7,"compiler zeros")
        if body not in offsets:
            offsets[body] = len(bodies)
            bodies.extend(body)
        candidates[name] = symbol
    require(len(candidates)==4 and len(offsets)==2 and len(bodies)==737,"two alias pairs")
    for body in offsets:
        n = len(body)
        syms = [s for s in candidates if methods[s][0]==body]
        links = methods[syms[0]][1]
        rel = fields(links)
        require(len(syms)==2 and fields(methods[syms[1]][1])==rel,"pair fields")
        starts = sorted(t for t,e in frames.items() if t+n==e)
        scores = [compare(body,read(".text",t,n),rel) for t in starts]
        matches = [t for t,r in zip(starts,scores) if r["relocation_qualified"]]
        require(len(starts)=={355:103,382:93}[n] and
                matches==[v for v in SITES if frames[v]-v==n],"all equal-size FDEs")
        domains[n] = dict(starts=starts,raw_equal_bytes=[r["raw_equal_bytes"] for r in scores],
                          matches=matches,symbols=sorted(candidates[s] for s in syms),
                          source_sha256=digest(body))

    def formatter(site,field):
        require(read(".text",site+field-3,3)[:2]==b"\x48\x8d" and site+field+4<=frames[site],
                "Expected table reference")
        table = address(site,field)
        require(read(".data.rel.ro",table,32)==struct.pack("<QQQQ",0,0,1,0),"Expected table")
        fmt = slots[table+24]
        require(frames[fmt]==fmt+25 and read(".text",fmt,14).hex()=="488b3e488b4608488b4018488d35"
                and read(".text",fmt+18,1)==b"\xba" and read(".text",fmt+23,2)==b"\xff\xe0",
                "literal formatter")
        addr = address(fmt,14)
        size = int.from_bytes(read(".text",fmt+19,4),"little")
        return dict(table=table,formatter=fmt,address=addr,literal=read(".rodata",addr,size).decode())

    def witness(start,name):
        code,rels = methods[name]
        target = read(".text",start,len(code))
        score = compare(code,target,fields(rels))
        require(frames[start]==start+len(code) and score["relocation_qualified"],
                "complete witness "+hex(start))
        return dict(start=start,end=frames[start],symbol=demangle(name),comparison=score,
                    source_sha256=digest(code),target_sha256=digest(target))

    def checked_call(t,p):
        require(t+p+4<=frames[t],"operand extent")
        dest = call(t,p)
        require(dest in frames,"direct callee FDE")
        return dest

    for v,(index,caller,p,q) in SITES.items():
        n = frames[v]-v
        u = checked_call(v,214)
        label = formatter(u,39)
        outer = label["literal"]
        require(outer=={355:"struct UniqueKeyState",382:"struct HashHardQuorum"}[n],"payload family")
        tuple_label = formatter(v,41)
        require(tuple_label==formatter(v,165) and tuple_label["literal"]=="a tuple of size 2",
                "tuple arity")
        require(checked_call(caller,1144)==v,"caller destination")
        sibling = 1881 if n==355 else 1949
        first = checked_call(caller,sibling)
        second = checked_call(first,p)
        third = checked_call(second,q)
        if n==382:
            evidence = formatter(third,39)
            literal = evidence["literal"]
            require(literal.startswith("tuple struct "),"hash field")
            key = literal.removeprefix("tuple struct ")
        else:
            require(third+284<=frames[third] and read(".text",third+266,1)==b"\xb9" and
                    read(".text",third+271,9).hex()=="4c89f74c89e6488d15","key field name and length")
            size = int.from_bytes(read(".text",third+267,4),"little")
            at = address(third,280)
            key = read(".rodata",at,size).decode()
            evidence = dict(field=280,length_field=267,address=at,literal=key)
        require(key in ("L1Hash","AbciDigest"),"distinct key name")
        names = [s for s in candidates if len(methods[s][0])==n]
        name, = [s for s in names if outer[7:]+"<alt_state_decode::"+key in candidates[s]]
        rejected, = [s for s in names if s!=name]
        body,links = methods[name]
        symbol = candidates[name]
        rel = fields(links)
        refs = {pos:s[0] for pos,k,a,s in links}
        require(key in demangle(refs[214]) and outer[7:] in demangle(refs[214]) and
                "U8Deserializer" in demangle(refs[214]),"reported U8 visitor")
        caller_name, = [s for s,(code,edges) in methods.items() if len(code)==frames[caller]-caller and
                        any((i,k,a,x[0])==(1144,4,-4,name) for i,k,a,x in edges)]
        require(key in demangle(caller_name) and any(i==sibling and key in demangle(s[0])
                and outer[7:] in demangle(s[0]) for i,k,a,s in methods[caller_name][1]),"caller type")
        length = checked_call(v,53)
        require(length==checked_call(v,180) and refs[53]==refs[180] and
                "::invalid_length" in demangle(refs[53]),"length failure calls")
        require(address(v,n-4) in slots and slots[address(v,n-4)]==0x1681da0 and
                "panic_const_add_overflow" in demangle(refs[n-4]),"checked sequence increment")
        # Compare the compiler location with the target while retaining the source root gap.
        obj,loc = data[refs[n-10]]
        (i,k,a,path), = obj.rels(loc[2])
        source = obj.symbol_bytes(path).rstrip(b"\x00")
        location = address(v,n-10)
        target_path = read(".rodata",slots[location],64)
        require((i,k,a)==(0,1,0) and source.endswith(b"serde_core-1.0.229/src/de/value.rs") and
                target_path.endswith(b"serde_core/src/de/value.rs") and
                obj.symbol_bytes(loc)==struct.pack("<QQII",0,len(source),1096,17) and
                read(".data.rel.ro",location,24)==struct.pack("<QQII",0,64,1096,17),
                "sequence iterator overflow location")

        target = read(".text",v,n)
        score = compare(body,target,rel)
        require(score["relocation_qualified"] and not score["raw_equal"],"full tuple comparison")
        row = dict(start=v,end=v+n,symbol=symbol,rejected_symbol=candidates[rejected],
                   source_offset=offsets[body],source_body_sha256=digest(body),
                   target_body_sha256=digest(target),relocations=rel,comparison=score,
                   tuple_expected=tuple_label,payload_expected=label,key=key,key_evidence=evidence,
                   path=[[caller,sibling],[first,p],[second,q],[third,39 if n==382 else 280]],
                   caller=witness(caller,caller_name),visitor=witness(u,refs[214]),
                   invalid_length=witness(length,refs[53]),panic_location=location)
        if index is None:
            controls.append(row)
        else:
            prev = old[index]
            off = prev["source_offset"]
            before = archive[off:off+n]
            prior = compare(before,target,rel)
            require(prev["start"]==v and prev["end"]==v+n and prev["relocations"]==rel and
                    prev["source_body_sha256"]==digest(before) and prev["target_body_sha256"]==digest(target)
                    and not prior["relocation_qualified"] and
                    prior["raw_equal_bytes"]+2==score["raw_equal_bytes"],"prior comparison")
            row.update(phase=1,id=prev["id"],dependency=prev["dependency"],previous_index=index,
                       previous_sha256=digest(before),previous_comparison=prior)
            rows.append(row)
        canonical = domains[n]["matches"][0]
        for field in rel:
            if field["kind"] not in (4,9):
                continue
            detail = audit["site"](elf,v,canonical,field,demangle(refs[field["offset"]]))
            require(detail["result"] in ("same-address","displacement-only","identical-body"),
                    "shared source peer callee")
            peers.append(dict(start=v,canonical=canonical,**detail))
        if index is None:
            continue
        ignore = {j+i for j,k,a,s in links for i in range(4)}
        for i in range(n):
            if i in ignore:
                continue
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(bytes(bad),target,rel)["relocation_qualified"],"corrupted compiler byte")
        for i in range(len(rel)):
            require(not compare(body,target,rel[:i]+rel[i+1:])["relocation_qualified"],"missing field")
        for t in (v-1,v+1):
            require(not compare(body,read(".text",t,n),rel)["relocation_qualified"],"shifted FDE")
    require((len(rows),len(controls),len(peers))==(8,4,48),"evidence totals")
    for symbol in candidates.values():
        require(sum(r["symbol"]==symbol for r in rows)==2 and
                sum(r["symbol"]==symbol for r in controls)==1,"peer cohort")
    report = dict(target_sha256=TARGET,source_sha256=digest(bodies),records=rows,
                  controls=controls,domains=domains,peer_checks=peers)
    print("node #115",TARGET,"4 source symbols, 196 FDEs, 12 matches, 4 controls")
    print("2713 to 2729 of 2948 raw, 2724/2724 literals, 56 unresolved compiler fields")
    print("12 tuple callers, 12 payload visitors, 12 key paths, 48 callee checks")
    print("Rejected 2724 corruptions, 56 omitted fields, 16 shifted extents, 12 wrong key assignments")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),
            "bodies.bin":bytes(bodies)}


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
