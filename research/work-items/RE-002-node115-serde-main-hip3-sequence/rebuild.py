"""Compare three SeqDeserializer byte-sequence methods for MainOrHip3 on #115."""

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
AUDIT = "RE-005-node115-reuse-callee-audit"
DEX = "RE-007-node115-dex-registry-identity-batch-"
CASES = {
    0x233d7b0: (70,45,0x184b270,0x2bc3200,0x644c858,0x2c7ce10,0x642e2b8),
    0x3b6ab40: (225,132,0x2fd1aa0,0x449fc10,0x648a060,0x44dc970,0x6473f88),
    0x4e15d40: (None,202,0x4822800,0x549dfb0,0x64a9858,0x5616a50,0x649cef8),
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
    for path in sorted(objects.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k!=2 or not sec or not n:
                continue
            if n!=176 and not (n in (25,131) and "MainOrHip3" in name):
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
    directory = base/(DEX+"9")
    manifest = pinned(directory/"MANIFEST.sha256","d93bee6d643c7f0e1be429a6a4d70b016269da217272c136326ba29db3881862")
    for line in manifest.decode().splitlines():
        h,path = line.split("  ")
        pinned(directory/path,h)
    dex = json.loads((directory/"census.json").read_bytes())["windows"]
    blob = (directory/"bodies.bin").read_bytes()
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
    candidates = []
    winners = []
    for name,(code,links,_,_) in sorted(methods.items()):
        if len(code)!=176:
            continue
        checks = [compare(code,read(".text",v,176),fields(links)) for v in CASES]
        candidates.append(dict(symbol=demangle(name),source_sha256=digest(code),
                               differences=[len(c["non_relocation_difference_offsets"]) for c in checks]))
        if any(c["relocation_qualified"] for c in checks):
            require(all(c["relocation_qualified"] for c in checks),"consistent candidate")
            winners.append(name)
    key, = winners
    body,links,obj,_ = methods[key]
    rel = fields(links)
    require(len(candidates)==6 and "next_element_seed" in key and "MainOrHip3" in key,
            "typed sequence reader")
    require([(p,k,a) for p,k,a,s in links]==[(99,4,-4),(154,9,-4),(166,2,-4),(172,9,-4)]
            and all(body[p:p+4]==bytes(4) for p,k,a,s in links),"four unresolved operands")
    names = {p:s for p,k,a,s in links}
    require(names[154][0]=="memcpy" and "panic_const_add_overflow" in names[172][0],"runtime helpers")
    loc = names[166]
    (p,k,a,file), = obj.rels(loc[2])
    path = obj.symbol_bytes(file).rstrip(b"\0")
    suffix = b"/src/de/value.rs"
    require((p,k,a)==(0,1,0) and obj.symbol_bytes(loc)==struct.pack("<QQII",0,len(path),1096,17)
            and path.endswith(suffix),"compiler overflow location")
    got = 0x64df508
    symbol, = [kind>>32 for v,kind,add in struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
               if v==got and kind&0xffffffff==6 and add==0]
    dyn = parts[".dynsym"]["address"]+symbol*24
    which = struct.unpack("<I",read(".dynsym",dyn,4))[0]
    require(read(".dynstr",parts[".dynstr"]["address"]+which,7)==b"memcpy\0","dynamic memcpy")

    visit = names[99][0]
    code,edges,peerobj,_ = methods[visit]
    table = edges[0][3]
    (p,k,a,formatter), = peerobj.rels(table[2])
    require("U8Deserializer" in demangle(visit) and len(code)==131 and edges[0][:3]==(39,2,-4)
            and (p,k,a)==(24,1,0),"typed byte method")
    fmtcode,fmtedges,fmtobj,_ = methods[formatter[0]]
    (p,k,a,text), = fmtedges
    literal = b"enum MainOrHip3"
    require((p,k,a)==(14,2,-4) and fmtobj.section(text[2])==literal,"compiler Expected literal")
    domain = sorted(v for v,e in frames.items() if e-v==176)
    scores = {v:compare(body,read(".text",v,176),rel) for v in domain}
    require(len(domain)==114 and [v for v,c in scores.items() if c["relocation_qualified"]]==list(CASES),
            "complete FDE search")
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    rows,peers,paths = [],[],[]
    for v,(index,dx,caller,callee,vt,fmt,desc) in CASES.items():
        r = dex[dx]
        off = r["offset"]
        target = read(".text",v,176)
        result = scores[v]
        require(r["start"]==v and r["end"]==frames[v]==v+176 and r["symbol"]==demangle(key) and
                r["body_sha256"]==digest(body) and r["target_body_sha256"]==digest(target) and
                blob[off:off+176]==body and r["raw_equal_bytes"]==result["raw_equal_bytes"]==161 and
                [dict(offset=f["offset"],kind=f["type"],addend=f["addend"],width=4)
                 for f in r["relocations"]]==rel,"prior decoder and fresh object")
        require(call(caller,2880)==v and frames[caller]==caller+4409 and call(v,99)==callee,
                "caller and byte path")
        byte_check = compare(code,read(".text",callee,131),fields(edges))
        fmt_check = compare(fmtcode,read(".text",fmt,25),fields(fmtedges))
        require(frames[callee]==callee+131 and frames[fmt]==fmt+25 and
                byte_check["relocation_qualified"] and fmt_check["relocation_qualified"] and
                address(callee,39)==vt and read(".data.rel.ro",vt,32)==peerobj.symbol_bytes(table) and
                slots[vt+24]==fmt and read(".rodata",address(fmt,14),15)==literal,"enum evidence")
        require(address(v,154)==got and slots[address(v,172)]==0x1681da0 and
                frames[0x1681da0]==0x1681da0+25 and address(v,166)==desc and
                read(".data.rel.ro",desc,24)==struct.pack("<QQII",0,64,1096,17) and
                read(".rodata",slots[desc],64).endswith(suffix),"runtime and source location")
        paths.append(dict(start=v,prior_decoder_index=dx,caller=caller,caller_position=2880,callee=callee,
                          callee_symbol=demangle(visit),callee_comparison=byte_check,table=vt,formatter=fmt,
                          formatter_comparison=fmt_check,descriptor=desc,memcpy=got,panic=0x1681da0))
        if index is None:
            continue
        detail = audit["site"](elf,v,0x4e15d40,rel[0],demangle(visit))
        require(detail["result"]=="displacement-only","byte-reader peer")
        peers.append(detail)
        prev = old[index]
        off = prev["source_offset"]
        before = archive[off:off+176]
        prior = compare(before,target,prev["relocations"])
        require(prev["id"]==f"node115-i3929-hse3-{v:x}" and prev["start"]==v and prev["end"]==frames[v] and
                prev["source_body_sha256"]==digest(before) and prev["target_body_sha256"]==digest(target) and
                prev["relocations"]==rel and prior["non_relocation_difference_offsets"]==[6,43,145] and
                prior["raw_equal_bytes"]==158,"preserved HSE3 discrepancy")
        rows.append(dict(start=v,end=v+176,id=prev["id"],previous_index=index,phase=3,
            previous_sha256=digest(before),previous_comparison=prior,source_offset=0,source_symbol=demangle(key),
            source_body_sha256=digest(body),target_body_sha256=digest(target),relocations=rel,comparison=result))
        skip = {p+i for p,k,a,s in links for i in range(4)}
        for i in range(176):
            if i not in skip:
                bad = bytearray(body)
                bad[i] ^= 1
                require(not compare(bytes(bad),target,rel)["relocation_qualified"],"corruption")
        for i,f in enumerate(rel):
            require(not compare(body,target,rel[:i]+rel[i+1:])["relocation_qualified"],"missing operand")
            pos = f["offset"]
            altered = bytearray(target)
            altered[pos] ^= 1
            require(compare(body,altered,rel)["relocation_qualified"] and
                    v+pos+4+struct.unpack_from("<i",altered,pos)[0]!=address(v,pos),"operand mutation")
        for t in (v-1,v+1):
            require(not compare(body,read(".text",t,176),rel)["relocation_qualified"],"shifted start")

    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=rows,domain=domain,candidates=candidates,
                  peer_checks=peers,paths=paths,scores=[[s["raw_equal_bytes"],
                  len(s["non_relocation_difference_offsets"])] for s in scores.values()])
    print("node #115",TARGET,"6 compiler methods, 114 equal-length FDEs, 3 qualifying sites")
    print("2 historical rows, 316 to 322 of 352 raw, 320/320 literals, 8 unresolved fields")
    print("Three caller paths and enum tables, 2 displacement-only peer checks")
    print("Rejected 320 corruptions, 8 missing operands, 8 reference changes and 4 shifted starts")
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
