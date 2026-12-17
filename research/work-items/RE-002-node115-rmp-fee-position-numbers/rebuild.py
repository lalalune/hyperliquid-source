"""Check numeric rmp-serde visitor specializations against two #115 function extents."""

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
HSE = "RE-002-i3929-harness-same-extent-wave3"
CASES = {
    0x342c8a0: ("FeeTrial",193,473,0x77d2a0,0x6475158,0x3c4d2b0,0x64e34b0,
                (0x19f23f0,0x31d8560,0x48c18d0)),
    0x343f2f0: ("Position",194,474,0x780958,0x6489800,0x44dc730,0x64e46d0,
                (0x1bb6b90,0x32d3c90,0x49394a0)),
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
    for path in sorted(objects.glob("rmp_fee_trials-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k!=2 or not sec or not n:
                continue
            if n != 713 and not (("FeeTrial" in name or "Position" in name) and (n == 25 or 110 <= n <= 130 or n>5000)):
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
    pinned(HERE/"probe/Cargo.toml","49d9aba47d81daa6788e29e529ad2eab873f6f042629bb3cd3d6834cc19f9851")
    pinned(HERE/"probe/Cargo.lock","b20c8e3a149fabca6b0a58a415fd488b4f4f034653896734ef5d6a6a48ef7ca3")
    pinned(HERE/"probe/src/main.rs","4ff60213584e547ba9dbd080c36ede4b637128eb728dafbc26a007dc8343bd47")
    pinned(HERE/"probe/src/lib.rs","d002a7e49c60d030308eba5a24b19285d2eb5700ce200680f75859319dd2eed1")
    old = json.loads(pinned(base/HSE/"census.json",
        "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))["records"]
    archive = pinned(base/HSE/"bodies.bin",
        "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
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



    methods = collect(base,objects)
    domain = sorted(v for v,end in frames.items() if end-v == 713)
    require(len(domain)==44,"same-length FDE count")
    probes = {}
    for key,(body,links,obj,sec) in methods.items():
        if len(body)!=713:
            continue
        name = demangle(key)
        require(name.startswith("rmp_serde::decode::any_num::<rmp_serde::decode::ReadRefReader")
                and name.endswith("::deserialize::__Visitor>"), "numeric specialization")
        label, = [label for label,*_ in CASES.values() if "rmp_fee_trials::"+label+" as " in name]
        require(len(links)==16 and all(k in (2,4) and a==-4 and body[p:p+4]==bytes(4)
                                       for p,k,a,s in links),"compiler placeholders")
        require(label not in probes,"distinct source")
        probes[label] = key
    require(set(probes)=={"FeeTrial","Position"},"all source candidates")

    records = []
    produced = b""
    for v,(label,ix,short,table,expected,fmt,slot,callers) in CASES.items():
        key = probes[label]
        body,links,obj,sec = methods[key]
        rel = fields(links)
        target = read(".text",v,713)
        prev = old[ix]
        off = prev["source_offset"]
        before = archive[off:off+713]
        require(prev["id"]==f"node115-i3929-hse3-{v:x}" and prev["start"]==v and
                prev["end"]==frames[v]==v+713 and prev["relocations"]==rel and
                prev["source_body_sha256"]==digest(before) and
                prev["target_body_sha256"]==digest(target),"HSE3 identity")
        prior = compare(before,target,rel)
        wrong = [483,558] if label=="FeeTrial" else [484,559]
        require(prior["raw_equal_bytes"]==661 and not prior["relocation_qualified"] and
                prior["non_relocation_difference_offsets"]==wrong and
                [p for p in range(713) if before[p]!=body[p]]==wrong,"archived mismatch")
        scores = [compare(body,read(".text",t,713),rel) for t in domain]
        result = scores[domain.index(v)]
        require([t for t,c in zip(domain,scores) if c["relocation_qualified"]]==[v] and
                result["raw_equal_bytes"]==663 and result["equal_non_relocation_bytes"]==649 and
                not result["raw_equal"],"unique unlinked result")
        other, = [n for n in probes.values() if n!=key]
        cross = compare(methods[other][0],target,fields(methods[other][1]))
        require(not cross["relocation_qualified"] and
                len(cross["non_relocation_difference_offsets"])==25,"swapped source")
        refs = {p:s for p,k,a,s in links}
        require([p for p,k,a,s in links if k==2]==[24,short] and address(v,24)==table,
                "table and short read")
        jump = sorted(obj.rels(refs[24][2]))
        require([p for p,k,a,s in jump]==list(range(0,132,4)),"complete marker table")
        dests = []
        for p,k,a,s in jump:
            t = table+struct.unpack("<i",read(".rodata",table+p,4))[0]
            require(k==2 and s[2]==sec and v<=t<v+713 and t==v+a-p,"marker destination")
            dests.append(t)
        desc = address(v,short)
        (p,k,a,text), = obj.rels(refs[short][2])
        msg = obj.symbol_bytes(text)
        require(desc==0x64622f0 and (p,k,a)==(0,1,0) and msg==b"failed to fill whole buffer"
                and obj.symbol_bytes(refs[short])==read(".data.rel.ro",desc,24)==struct.pack("<QQQ",0,27,37)
                and read(".rodata",slots[desc],len(msg))==msg,"short read descriptor")

        fmtname, = [n for n in methods if f"rmp_fee_trials::{label} as " in demangle(n) and
                    demangle(n).endswith("::__Visitor as serde_core::de::Expected>::fmt")]
        visits = []
        for p,k,a,s in links:
            if k!=4:
                continue
            t = call(v,p)
            peer,edges,peerobj,_ = methods[s[0]]
            symbol = demangle(s[0])
            check = compare(peer,read(".text",t,len(peer)),fields(edges))
            require(frames[t]==t+len(peer) and check["relocation_qualified"] and
                    "::visit_" in symbol and f"rmp_fee_trials::{label} as " in symbol,"typed visit")
            pos,kind,add,sym = edges[0]
            require((kind,add)==(2,-4) and address(t,pos)==expected and slots[expected+24]==fmt
                    and read(".data.rel.ro",expected,32)==struct.pack("<QQQQ",0,0,1,0),
                    "Expected table")
            (at,kind,add,formatter), = peerobj.rels(sym[2])
            require((at,kind,add,formatter[0])==(24,1,0,fmtname) and
                    peerobj.symbol_bytes(sym)==read(".data.rel.ro",expected,32),
                    "compiler visitor table and formatter")
            visits.append(dict(offset=p,callee=t,symbol=symbol,comparison=check,
                               table_field=pos,source_sha256=digest(peer)))
        require(len(visits)==14 and len({x["callee"] for x in visits})==12,"visitor graph")
        code,r,fobj,_ = methods[fmtname]
        fc = compare(code,read(".text",fmt,25),fields(r))
        (pos,kind,add,lit), = r
        text = ("struct "+label).encode()
        require((pos,kind,add)==(14,2,-4) and frames[fmt]==fmt+25 and fc["relocation_qualified"]
                and read(".rodata",address(fmt,14),15)==fobj.section(lit[2])==text,"formatter text")

        # Trace caller evidence separately from qualifying the two any_num bodies.
        (caller,sz), = [(name,len(b)) for name,(b,r,_,_) in methods.items() if
                        "any_inner" in name and any((p,k,a,s[0])==(105,9,-4,key) for p,k,a,s in r)]
        if label=="FeeTrial":
            size,field = 5212,168
            names = {624:b"FeeRateMapSerde",1991:b"FeeRateMapSerde",2164:b"FeeRateMapSerde",
                     2084:b"Date",3276:b"Date",4868:b"n",4877:b"b",4886:b"e"}
            require(sz==5636,"FeeTrial caller size")
        else:
            size,field = 5499,169
            names = {417:b"Szi",754:b"Szi",835:b"Ntl",4940:b"Ntl",
                     5155:b"s",5164:b"e",5173:b"f",5182:b"M",5191:b"l"}
            require(sz==6136,"Position caller size")
        require(slots[slot]==v and size!=sz,"caller extent mismatch retained")
        for c in callers:
            require(frames[c]==c+size and address(c,field)==slot and read(".text",c+field-2,2)==b"\xff\x15",
                    "caller GOT edge")
            for p,literal in names.items():
                require(read(".rodata",address(c,p),len(literal))==literal,"caller literal")
            if label=="FeeTrial":
                require(read(".text",c+0x10f8,20).hex()=="0f115b30f30f7f53200f114b100f110344896b40",
                        "two inline fee maps followed by a 32-bit date")

        skip = {p+i for p,k,a,s in links for i in range(4)}
        for i in range(713):
            if i in skip:
                continue
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(bytes(bad),target,rel)["relocation_qualified"],"corruption")
        for i in range(16):
            require(not compare(body,target,rel[:i]+rel[i+1:])["relocation_qualified"],"missing field")
        for u in (v-1,v+1):
            require(not compare(body,read(".text",u,713),rel)["relocation_qualified"],"shifted start")

        records.append(dict(id=prev["id"],phase=3,previous_index=ix,previous_sha256=digest(before),
            previous_comparison=prior,start=v,end=v+713,target_body_sha256=digest(target),label=label,
            source_symbol=demangle(key),source_offset=len(produced),source_body_sha256=digest(body),
            relocations=rel,comparison=result,other_specialization=cross,table=table,destinations=dests,
            short_read=desc,visits=visits,expected=expected,formatter=fmt,formatter_comparison=fc,
            callers=callers,caller_slot=slot,caller_field=field,caller_extent=size,
            compiler_caller=demangle(caller),compiler_caller_extent=sz,
            domain_scores=[[s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])] for s in scores]))
        produced += body
    report = dict(target_sha256=TARGET,source_sha256=digest(produced),records=records,domain=domain)
    print("node #115",TARGET,"2 specializations, 44 equal-length FDEs, 2 unique matches")
    print("1326/1426 raw, 1298/1298 literals, 32 unresolved fields, previous raw 1322")
    print("66 marker arms, 2 short-read descriptors, 28 calls, 24 visitors and 2 formatters")
    print("Six native callers corroborate the types. Probe caller extents differ.")
    print("Rejected 1298 corruptions, 32 omitted fields, 4 shifts, 2 wrong types")
    return {"comparison.json":(json.dumps(report,separators=(",",":"))+"\n").encode(),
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
