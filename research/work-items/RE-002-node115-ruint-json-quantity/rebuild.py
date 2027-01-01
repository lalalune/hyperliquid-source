"""Rebuild ruint::Uint<64,1> and check both native JSON readers, including their unequal drop helpers."""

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
AUDIT = "RE-005-node115-reuse-callee-audit"
WAVE = "RE-002-node115-thinlto-wave3-census"
SITES = [0x29ffb40,0x43c4dd0]
CALLERS = [(0x1efca80,4312,0x1d6ee40),(0x401f5f0,4367,0x3eecde0)]
FORMATTERS = [0x29b02b0,0x43514e0]
TYPE = ("<ruint::Uint<64: usize, 1: usize> as serde_core::de::Deserialize>::"
        "deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>")
FMT = "<ruint::support::serde::HrVisitor<64: usize, 1: usize> as serde_core::de::Expected>::fmt"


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
    hits = []
    for path in sorted(objects.glob("thinlto_w3_matrix*.rcgu.o")):
        data = path.read_bytes()
        if b"ruint" not in data or not data.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](data)
        for name,k,s,o,n in obj.syms:
            if k==2 and s and "ruint" in name and "deserialize" in name and demangle(name)==TYPE:
                require(not o and n==1460,"whole ruint STT_FUNC")
                hits.append((obj,s))
    (obj,section), = hits
    raw = obj.section(section)
    rels = sorted(obj.rels(section))
    require(digest(raw)=="5f180d26a46b9aff9717846478f9f88bfe08155bf42b28a20b5409b2e19b4df3"
            and len(rels)==36 and all(k in (2,4,9) and a==-4 and raw[p:p+4]==bytes(4)
            for p,k,a,s in rels),"unlinked body")
    refs = {p:s for p,k,a,s in rels}
    table = refs[254][2]
    jumps = list(obj.rels(table))
    require(obj.section(table)==bytes(132) and [p for p,k,a,s in jumps]==list(range(0,132,4))
            and all(k==2 and s[2]==section for p,k,a,s in jumps),"33 compiler case labels")
    targets = [a-p for p,k,a,s in jumps]
    require(set(targets)=={267,450,634,922,1040,786},"jump destinations")
    vtable = refs[324]
    require(all(refs[p]==vtable for p in [584,843,1214])
            and obj.symbol_bytes(vtable)==struct.pack("<QQQQ",0,0,1,0),"Expected vtable")
    (off,ty,add,formatter), = obj.rels(vtable[2])
    require((off,ty,add)==(24,1,0) and demangle(formatter[0])==FMT,"formatter identity")
    fmt = obj.symbol_bytes(formatter)
    fmt_links = list(obj.rels(formatter[2]))
    require(len(fmt)==62 and [f[0] for f in fmt_links]==[30,42,53],"formatter extent")
    props = {}
    for p,kind,addend,s in rels:
        if p==254:
            role = "switch table"
        elif p in (324,584,843,1214):
            role = FMT
        elif kind==2:
            d = obj.section(s[2])[s[3]:s[3]+24]
            _,n,line,col = struct.unpack("<QQII",d)
            (q,t,a,ref), = obj.rels(s[2])
            require((q,t)==(s[3],1),"compiler file pointer")
            path = obj.section(ref[2])[ref[3]+a:ref[3]+a+n]
            role = path.rsplit(b"/",1)[1].decode()
            require(role in ("read.rs","de.rs"),"serde_json source")
            props[p] = [role,line,col]
            continue
        else:
            role = demangle(parser["name"](obj,s))
            role = re.sub(r"::h[a-f0-9]{16}$","",role)
        props[p] = role
    require("Uint<64: usize, 1: usize>" in props[555] and "from_str" in props[555],
            "FromStr call")
    return raw,fields(rels),targets,fmt,fields(fmt_links),props


def generate(base,objects,alternate):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    directory = base/WAVE/"w3_matrix"
    pinned(directory/"Cargo.toml","f429c8700bc159827b526caec1e2961e8b7c0230d51211ef5abaeb11cfabfe10")
    pinned(directory/"Cargo.lock","898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59")
    pinned(directory/"src/main.rs","5d12c7adef93db9aa382d28236dda8b0390c67c478a7275cd7889b9e47e3a0ee")
    releases = json.loads(pinned(base/"RE-002-node115-serde-json-release-sites/comparison.json",
        "8d53df17a12ef7b9d4b9e7f5c1fb6c110045a4eee042feece970e244511c82b6"))
    require(releases["target_sha256"]==TARGET,"location inventory")
    raw,rel,jumps,fmt,fmt_rels,props = collect(base,objects)
    n = len(raw)
    controls = collect(base,alternate)
    require(controls[:-1]==(raw,rel,jumps,fmt,fmt_rels) and controls[-1]==props |
            {1330:["read.rs",570,9]},"1.0.152 alternate positions and compiler bytes")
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


    plt = 0x63f0a50
    jump = read(".plt",plt,6)
    got = plt+6+struct.unpack("<i",jump[2:])[0]
    require(jump[:2]==b"\xff\x25" and got==0x64ee178,"unwind GOT")
    s = parts[".rela.plt"]
    symbol, = [k>>32 for v,k,a in struct.iter_unpack("<QQq",read(".rela.plt",s["address"],s["size"]))
               if v==got and k&0xffffffff==7 and a==0]
    dyn = parts[".dynsym"]["address"]+symbol*24
    which = struct.unpack("<I",read(".dynsym",dyn,4))[0]
    require(read(".dynstr",parts[".dynstr"]["address"]+which,15)==b"_Unwind_Resume\0","unwind import")

    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    checks = [audit["site"](elf,SITES[1],SITES[0],f,props[f["offset"]]) for f in rel]
    from collections import Counter
    require(Counter(r["result"] for r in checks)=={
        "no-fde":10,"displacement-only":9,"same-address":12,"fde-size-differs":5},
        "preserve peer differences")
    require([r["offset"] for r in checks if r["result"]=="fde-size-differs"]==
            [913,1403,1416,1429,1442],"drop edge positions")
    domain = sorted(v for v,e in frames.items() if e==v+n)
    trial = {v:compare(raw,read(".text",v,n),rel) for v in domain}
    require(len(domain)==6 and [v for v,s in trial.items() if s["relocation_qualified"]]==SITES,
            "all 1460-byte text FDEs")
    cases = []
    for i,v in enumerate(SITES):
        target = read(".text",v,n)
        c = trial[v]
        require(not c["raw_equal"] and c["raw_equal_bytes"]==1317 and
                c["equal_non_relocation_bytes"]==1316,"all literals")
        callers = CALLERS[i]
        reader,extent,seq = callers
        require(frames[reader]==reader+extent and frames[seq]==seq+120
                and call(reader,2026)==call(reader,2738)==call(seq,70)==v,
                "two quantity reads and one SeqAccess caller")
        require(call(reader,528)==call(reader,1835)==(0x29ff420,0x43c5390)[i],
                "adjacent U256 calls are distinct")
        operands = {f["offset"]:address(v,f["offset"]) for f in rel}
        require(call(v,555)==(0x29fe020,0x43bfb00)[i] and frames[operands[555]]==operands[555]+124
                and call(v,1450)==plt,"FromStr and unwind")
        require(all(frames[operands[p]]==operands[p]+(103,258)[i]
                    for p in (913,1403,1416,1429,1442)),"different cleanup helpers")
        require(all(operands[p]==(0x29e1a00,0x4355b20)[i] for p in (1403,1416,1429,1442))
                and operands[913]==(0x29ecce0,0x4355b20)[i],"cleanup destinations")
        switch = operands[254]
        words = struct.unpack("<33i",read(".rodata",switch,132))
        local = [switch+x-v for x in words]
        require(local==jumps,"switch table from compiler section")
        for k in range(33):
            damaged = local.copy()
            damaged[k] += 1
            require(damaged!=jumps,"case corruption")
        table = operands[324]
        fmt_addr = FORMATTERS[i]
        require([operands[p] for p in [584,843,1214]]==[table]*3
                and read(".data.rel.ro",table,32)==struct.pack("<QQQQ",0,0,1,0)
                and slots[table+24]==fmt_addr and frames[fmt_addr]==fmt_addr+len(fmt),
                "shared Expected table")
        formatted = compare(fmt,read(".text",fmt_addr,len(fmt)),fmt_rels)
        require(formatted["relocation_qualified"] and fmt[15:19]==struct.pack("<I",8)
                and slots[address(fmt_addr,30)]==0x1689420 and slots[address(fmt_addr,53)]==0x1680500,
                "Expected::fmt byte width and formatting calls")
        literal = b"\x02a \xc0\x10 byte hex string\0"
        require(read(".rodata",address(fmt_addr,42),len(literal))==literal,
                "hex-string expectation")
        locations = {}
        for p in (1330,1343,1356,1369,1384):
            addr = operands[p]
            ptr,length,line,col = struct.unpack("<QQII",read(".data.rel.ro",addr,24))
            path = read(".rodata",slots[addr],length)
            name = props[p][0]
            require(ptr==0 and path.endswith(("/z_vendor/serde_json/src/"+name).encode())
                    and [addr,slots[addr]] in next(s["descriptors"] for s in releases["sites"]
                        if (s["file"],s["line"],s["column"])==("src/"+name,line,col)),
                    "pinned source position")
            locations[p] = [name,line,col]
            if p==1330:
                require(locations[p]==["read.rs",570,9] and props[p]==["read.rs",597,9],
                        "older reader position")
            else:
                require(props[p]==locations[p],"de.rs positions")
        covered = {f["offset"]+j for f in rel for j in range(4)}
        for p in sorted(set(range(n))-covered):
            bad = bytearray(raw)
            bad[p] ^= 1
            require(not compare(bytes(bad),target,rel)["relocation_qualified"],"literal mutation")
        for k,f in enumerate(rel):
            require(not compare(raw,target,rel[:k]+rel[k+1:])["relocation_qualified"],"omission")
            p = f["offset"]
            bad = bytearray(target)
            bad[p] ^= 1
            require(compare(raw,bytes(bad),rel)["relocation_qualified"]
                    and v+p+4+struct.unpack_from("<i",bad,p)[0]!=operands[p],"operand mutation")
        require(all(not compare(raw,read(".text",v+j,n),rel)["relocation_qualified"] for j in (-1,1)),
                "shifted starts")
        cases.append(dict(start=v,end=v+n,caller_sites=[[reader,2026],[reader,2738],[seq,70]],
                target_body_sha256=digest(target),comparison=c,operands=operands,
                native_locations=locations,formatter_start=fmt_addr,formatter=formatted,
                eligible=i==0))
    report = dict(target_sha256=TARGET,source_sha256=digest(raw),role=TYPE,
                  relocations=rel,references=props,jumps=jumps,expected_role=FMT,
                  alternate_read=controls[-1][1330],
                  cases=cases,peer_checks=checks,domain=domain,scores=[
                  [c["raw_equal_bytes"],len(c["non_relocation_difference_offsets"])]
                  for c in trial.values()])
    print("node #115",TARGET,"6 full FDEs, 2 literal matches, both 1317/1460 raw")
    print("Register only 0x29ffb40. 1316/1316 literals with all 36 compiler operands unresolved.")
    print("0x43c4dd0 comparison only. All five different cleanup edges retained.")
    print("1.0.154 read.rs:597:9, 1.0.152 and both native callers read.rs:570:9. Same unlinked body.")
    print("6 call sites, 2 expected tables, 66 branch labels, 10 source positions.")
    print("Rejected 2632 bytes, 72 omitted fields, 72 changed destinations, 66 branches and 4 shifts.")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),
            "bodies.bin":raw}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--alternate",type=Path,required=True)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects,args.alternate).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()

