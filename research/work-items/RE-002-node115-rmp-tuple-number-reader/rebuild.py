"""Compare one whole published HSE1 candidate to a fresh rmp-serde tuple reader."""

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
START = 0x34181b0
CALLERS = (0x1b463b0,0x339d080,0x49a56d0)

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
    methods = []
    for path in sorted(objects.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k!=2 or not sec or not n:
                continue
            if n not in (707,6041) and not (100<=n<130 and "visit_" in name):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted(obj.rels(sec))
            methods.append((name,obj.symbol_bytes(fn),links,obj))
    return methods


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
        "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))["records"][1419]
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

    v = START
    n = 707
    target = read(".text",v,n)
    before = archive[old["source_offset"]:old["source_offset"]+n]
    require(old["id"]=="node115-i3929-hse-34181b0" and old["start"]==v and
            frames[v]==old["end"]==v+n and old["target_body_sha256"]==digest(target) and
            old["source_body_sha256"]==digest(before),"archived candidate identity")
    prior = compare(before,target,old["relocations"])
    require(not prior["relocation_qualified"] and prior["raw_equal_bytes"]==632,
            "failed historical candidate")

    methods = collect(base,objects)
    candidates = []
    passing = []
    # Enumerate the same-length .text FDEs independently from the source candidates.
    domain = sorted(t for t,u in frames.items() if u==t+n)
    for name,body,links,obj in methods:
        if len(body)!=n:
            continue
        rel = fields(links)
        require(all(k in (2,4,9) and a==-4 and body[p:p+4]==bytes(4)
                    for p,k,a,s in links),"unmodified compiler fields")
        raw = compare(body,target,rel)
        candidates.append(dict(symbol=demangle(name),source_sha256=digest(body),
                               relocations=rel,comparison=raw))
        if raw["relocation_qualified"]:
            passing.append((name,body,links,obj))
    (name,body,links,obj), = passing
    symbol = demangle(name)
    require("rmp_serde::decode::any_num" in symbol and
            "TupleVisitor<alt_state_decode::Time, alt_state_decode::bridge::EthEventId>" in symbol,
            "tuple specialization")
    rel = fields(links)
    scores = [compare(body,read(".text",q,n),rel) for q in domain]
    require(len(domain)==65 and [q for q,c in zip(domain,scores) if c["relocation_qualified"]]==[v],
            "unique qualifying extent")
    result = scores[domain.index(v)]
    require(not result["raw_equal"] and result["raw_equal_bytes"]==657 and
            result["equal_non_relocation_bytes"]==643 and len(rel)==16,"unlinked comparison")
    require(old["relocations"] == [dict(f,offset=474) if f["offset"]==473 else f for f in rel]
            and not compare(body,target,old["relocations"])["relocation_qualified"],
            "stale field layout must fail")

    refs = {p:s for p,k,a,s in links}
    table = address(v,24)
    jump = sorted(obj.rels(refs[24][2]))
    require([x[0] for x in jump]==list(range(0,132,4)) and table==0x779680,
            "complete MessagePack marker table")
    body_section, = {s[2] for s in obj.syms if s[0]==name and s[4]==n}
    dests = []
    for p,k,a,s in jump:
        t = table+struct.unpack("<i",read(".rodata",table+p,4))[0]
        require(k==2 and s[2]==body_section and v<=t<v+n and t==v+a-p,"jump-table arm")
        dests.append(t)
    data = address(v,473)
    (p,k,a,text), = obj.rels(refs[473][2])
    message = obj.symbol_bytes(text)
    require((p,k,a)==(0,1,0) and message==b"failed to fill whole buffer" and
            obj.symbol_bytes(refs[473])==read(".data.rel.ro",data,24)==struct.pack("<QQQ",0,27,37)
            and read(".rodata",slots[data],len(message))==message,"short read descriptor")

    visits = []
    for p,k,a,s in links:
        if k!=4:
            continue
        callee = call(v,p)
        (key,peer,edges,_), = [m for m in methods if m[0]==s[0]]
        check = compare(peer,read(".text",callee,len(peer)),fields(edges))
        require(frames[callee]==callee+len(peer) and check["relocation_qualified"] and
                "::visit_" in demangle(key),"numeric visitor")
        table_addr = address(callee,edges[0][0])
        require(edges[0][1:3]==(2,-4) and table_addr==0x646d650 and
                read(".data.rel.ro",table_addr,32)==struct.pack("<QQQQ",0,0,1,0),
                "tuple Expected table")
        visits.append(dict(offset=p,callee=callee,symbol=demangle(key),comparison=check,
                           table_field=edges[0][0],source_sha256=digest(peer)))
    require(len(visits)==14 and len({r["callee"] for r in visits})==12,"visitor count")
    fmt = slots[table_addr+24]
    require(fmt==0x38db600 and frames[fmt]==fmt+25 and
            read(".text",fmt,14).hex()=="488b3e488b4608488b4018488d35" and
            read(".text",fmt+18,7).hex()=="ba11000000ffe0" and
            read(".rodata",address(fmt,14),17)==b"a tuple of size 2","tuple arity")

    callers = []
    (caller,source,edges,_), = [m for m in methods if len(m[1])==6041 and
        any((p,k,a,s[0])==(826,9,-4,name) for p,k,a,s in m[2])]
    require("VecDeque" in demangle(caller) and source[824:830]==b"\xff\x15"+bytes(4),
            "symbolic caller")
    for q in CALLERS:
        check = compare(source,read(".text",q,len(source)),fields(edges))
        slot = address(q,826)
        require(frames[q]==q+len(source) and check["relocation_qualified"] and
                read(".text",q+824,2)==b"\xff\x15" and slot==0x64e4238 and slots[slot]==v,
                "whole caller and GOT")
        callers.append(dict(start=q,symbol=demangle(caller),source_sha256=digest(source),
                            slot=slot,offset=826,comparison=check))

    ignore = {p+i for p,k,a,s in links for i in range(4)}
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
    record = dict(id=old["id"],phase=1,dependency=old["dependency"],start=v,end=v+n,
                  symbol=symbol,source_offset=0,source_body_sha256=digest(body),
                  target_body_sha256=digest(target),relocations=rel,comparison=result,
                  previous_index=1419,previous_sha256=digest(before),
                  previous_relocations=old["relocations"],previous_comparison=prior)
    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=[record],
                  candidates=candidates,domain=domain,domain_raw_equal_bytes=[c["raw_equal_bytes"] for c in scores],
                  qualifying_starts=[v],jump_table=table,jump_targets=dests,short_read_descriptor=data,
                  message=message.decode(),visitors=visits,expected_table=table_addr,expected_fmt=fmt,callers=callers)
    print("node #115",TARGET,"STT_FUNC candidates",len(candidates),"FDEs",len(domain))
    print(hex(v),"632 to 657 of 707 raw, 643/643 literals, 16 unresolved compiler fields")
    print("33 jump entries, one short read descriptor, 14 calls, 3 callers")
    print("Rejected 643 corruptions, 16 omitted fields, 2 shifted extents, previous field layout")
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
