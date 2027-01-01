"""Distinguish primitive-types readers using owned and borrowed Serde content."""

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
PRIM = "RE-002-i3929-serde-prim-vendor-wave1"
CASES = {
    0x285f8f0: ("H256",301,28,143,60,70,[0x41fa6b0,0x57c1610],[(0x206d880,6255),(0x20bf7f0,5644)]),
    0x285fb20: ("U256",302,29,251,63,72,[0x41fa8a0,0x57c19d0],[(0x20c5820,2316)]),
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
    for path in sorted(objects.glob("hl_i3929_spw1_prim-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k!=2 or not sec or not n:
                continue
            if not ((n in (143,251) and "primitive_types" in name) or
                    ("Content" in name and "deserialize_str" in name)):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links,obj,sec
    return methods


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    directory = base/PRIM
    manifest = pinned(directory/"MANIFEST.sha256","cfe5f51b540bed78e3102366de8fea76b44adbe73b001bfba443bd72f6dca412")
    for line in manifest.decode().splitlines():
        h,path = line.split("  ")
        pinned(directory/path,h)
    prim = json.loads((directory/"census.json").read_bytes())["records"]
    blob = (directory/"bodies.bin").read_bytes()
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


    got = 0x64df508
    symbol, = [kind>>32 for v,kind,add in struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
               if v==got and kind&0xffffffff==6 and add==0]
    dyn = parts[".dynsym"]["address"]+symbol*24
    which = struct.unpack("<I",read(".dynsym",dyn,4))[0]
    require(read(".dynstr",parts[".dynstr"]["address"]+which,7)==b"memcpy\0","dynamic memcpy")


    methods = collect(base,objects)
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    rows = []
    peers = []
    produced = b""
    for v,(label,index,dx,n,p,tag,alternates,callers) in CASES.items():
        target = read(".text",v,n)
        witnesses = {}
        for key,(body,links,obj,_) in methods.items():
            if len(body)!=n or label not in key:
                continue
            result = compare(body,target,fields(links))
            if not result["relocation_qualified"]:
                continue
            name = demangle(key)
            role, = [role for role in ("ContentDeserializer","ContentRefDeserializer")
                     if name==f"<primitive_types::{label} as serde_core::de::Deserialize>::deserialize::"
                              f"<serde::private::de::content::{role}<rmp_serde::decode::Error>>"]
            require(role not in witnesses and links[0][:3]==(p,4,-4),"distinct content candidates")
            witnesses[role] = key
        owned = witnesses["ContentDeserializer"]
        borrowed = witnesses["ContentRefDeserializer"]
        body,links,obj,_ = methods[owned]
        other,wrong,_,_ = methods[borrowed]
        rel = fields(links)
        require(other==body and fields(wrong)==rel and
                all(a==-4 and body[t:t+4]==bytes(4) for t,k,a,s in links),"unlinked alias")
        callee = links[0][3][0]
        rejected = wrong[0][3][0]
        inner,edges,_,_ = methods[callee]
        bad = methods[rejected][0]
        require("ContentDeserializer" in callee and "ContentRefDeserializer" in rejected
                and "impl_serde" in callee and len(inner)==503 and len(bad)==294,"callee roles")
        record = prim[dx]
        src = record["source_offset"]
        require(record["start"]==v and record["end"]==frames[v]==v+n and record["crate"]=="primitive-types"
                and record["crate_version"]=="0.12.2" and record["relocations"]==rel and
                record["source_body_sha256"]==digest(body) and blob[src:src+n]==body and
                record["target_body_sha256"]==digest(target),"previous vendored candidate")
        prev = old[index]
        off = prev["source_offset"]
        before = archive[off:off+n]
        prior = compare(before,target,prev["relocations"])
        require(prev["id"]==f"node115-i3929-hse2-{v:x}" and prev["start"]==v and prev["end"]==v+n and
                prev["source_body_sha256"]==digest(before) and prev["target_body_sha256"]==digest(target) and
                prev["relocations"]==rel and prior["non_relocation_difference_offsets"]==[tag] and
                before[tag]==18 and body[tag]==9 and [i for i in range(n) if before[i]!=body[i]]==[tag],
                "archived discriminant mismatch")
        require(all(call(c,q)==v and c+q+4<frames[c] for c,q in callers),"direct incoming calls")
        domain = sorted(q for q,e in frames.items() if e==q+n)
        scores = {q:compare(body,read(".text",q,n),rel) for q in domain}
        require(len(domain)==(215 if n==143 else 119)
                and [q for q,c in scores.items() if c["relocation_qualified"]]==[v]+alternates,
                "all matching FDEs")
        result = scores[v]
        require(not result["raw_equal"] and result["raw_equal_bytes"]==prior["raw_equal_bytes"]+1
                and result["equal_non_relocation_bytes"]==n-4*len(rel),"fresh comparison")
        if label=="U256":
            require([(k,w) for k,w,a,s in links]==[(63,4),(119,9),(231,2),(247,9)]
                    and links[1][3][0]=="memcpy" and "slice_index_fail" in links[3][3][0],"U256 helpers")
            loc = links[2][3]
            (t,k,a,file), = obj.rels(loc[2])
            path = obj.symbol_bytes(file).rstrip(b"\0")
            require((t,k,a)==(0,1,0) and obj.symbol_bytes(loc)==struct.pack("<QQII",0,len(path),97,2)
                    and path.endswith(b"/primitive-types-0.12.2/src/lib.rs"),"U256 source location")
        traces = []
        for site,reader in zip([v]+alternates,[0x1feed00,0x396e260,0x56955e0]):
            require(call(site,p)==reader and frames[reader]-reader==len(inner)!=len(bad),"owned callee")
            check = compare(inner,read(".text",reader,len(inner)),fields(edges))
            require(check["relocation_qualified"],"whole content reader")
            if label=="U256":
                location = address(site,231)
                require(address(site,119)==got and slots[address(site,247)]==0x16817e0
                        and read(".data.rel.ro",location,24)==struct.pack("<QQII",0,64,97,2)
                        and read(".rodata",slots[location],64).endswith(b"/primitive-types/src/lib.rs"),
                        "U256 helper routing and location")
            if site!=v:
                detail = audit["site"](elf,site,v,rel[0],demangle(callee))
                require(detail["result"]=="displacement-only","peer callee")
                peers.append(detail)
            traces.append(dict(start=site,reader=reader,comparison=check,reader_sha256=digest(inner)))
        row = dict(start=v,end=v+n,id=prev["id"],previous_index=index,phase=2,label=label,
                   previous_sha256=digest(before),previous_comparison=prior,
                   primitive_index=dx,source_offset=len(produced),source_symbol=demangle(owned),
                   source_body_sha256=digest(body),target_body_sha256=digest(target),relocations=rel,
                   comparison=result,callers=callers,traces=traces,callee=demangle(callee),
                   excluded_alias=demangle(borrowed),excluded_callee=demangle(rejected),
                   excluded_extent=len(bad),domain=domain,
                   scores=[[s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])]
                           for s in scores.values()])
        rows.append(row)
        produced += body
        skip = {pos+i for pos,k,a,s in links for i in range(4)}
        for i in range(n):
            if i not in skip:
                changed = bytearray(body)
                changed[i] ^= 1
                require(not compare(bytes(changed),target,rel)["relocation_qualified"],"byte corruption")
        for i,(pos,k,a,s) in enumerate(links):
            require(not compare(body,target,rel[:i]+rel[i+1:])["relocation_qualified"],"missing operand")
            altered = bytearray(target)
            altered[pos] ^= 1
            require(compare(body,altered,rel)["relocation_qualified"] and
                    v+pos+4+struct.unpack_from("<i",altered,pos)[0]!=address(v,pos),"changed operand")
        for t in (v-1,v+1):
            require(not compare(body,read(".text",t,n),rel)["relocation_qualified"],"shifted start")

    report = dict(target_sha256=TARGET,source_sha256=digest(produced),records=rows,peer_checks=peers)
    print("node #115",TARGET,"2 primitive-types readers, 334 equal-length FDEs")
    print("2 previous HSE2 rows, 372 to 374 of 394 raw, 374/374 literals, 5 unresolved fields")
    print("3 direct incoming calls, 4 displacement-only peers, two borrowed aliases rejected")
    print("Rejected 374 corruptions, 5 missing operands, 5 reference changes and 4 shifted starts")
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
