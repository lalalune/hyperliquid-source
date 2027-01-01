"""Rebuild the two EIP-4895 withdrawal sequence visitors with typed symbols."""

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
HSE = "RE-002-i3929-harness-same-extent-census"
AUDIT = "RE-005-node115-reuse-callee-audit"
ALLOY = "RE-002-node115-deps-wave-alloy-serde"
KEYS = (b"index", b"validatorIndex", b"address", b"amount")
CASES = {
    0x2689d40: (1050,156,0x1e396c0,515,0x642c438,0x5ea866,0x1dbe700,0x1f49800,2976),
    0x38a8670: (1467,249,0x3fc3820,566,0x6484fd8,0x7ca2a5,0x3f4cb30,0x40d2900,3058),
}
ROLE = ("<<alloc::vec::Vec<_> as serde_core::de::Deserialize>::deserialize::"
        "VecVisitor<alloy_eips::eip4895::Withdrawal> as serde_core::de::Visitor>"
        "::visit_seq::<serde_json::de::SeqAccess<serde_json::read::StrRead>>")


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
    for path in sorted(objects.glob("alloy_codecs-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if not sec or not n:
                continue
            if k==1 and n in (10,64) and name.startswith("anon."):
                data[name] = obj,fn
            if k!=2 or not ("Withdrawal" in name or "has_next_element" in name):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,parser["name"](obj,s)) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links
    key, = [n for n in methods if "VecVisitor" in n and "visit_seq" in n and demangle(n)==ROLE]
    body,links = methods[key]
    require(len(body)==423 and [(p,k) for p,k,a,n in links]==
            [(75,2),(158,4),(202,2),(210,4),(272,9),(334,9),(411,9),(419,4)]
            and all(a==-4 and body[p:p+4]==bytes(4) for p,k,a,n in links),"unlinked fields")
    names = {p:n for p,k,a,n in links}
    obj,sym = data[names[202]]
    require(obj.symbol_bytes(sym)==b"Withdrawal","compiler struct name")
    obj,sym = data[names[75]]
    table = obj.symbol_bytes(sym)
    require(table==b"".join(struct.pack("<QQ",0,len(k)) for k in KEYS)
            and [(p,k,a,obj.symbol_bytes(t)) for p,k,a,t in obj.rels(sym[2])]
            ==[(i*16,1,0,s) for i,s in enumerate(KEYS)],"compiler key table")
    require(demangle(names[158]).endswith("has_next_element::<serde_json::read::StrRead>")
            and demangle(names[210]).endswith("deserialize_struct::<<alloy_eips::eip4895::Withdrawal "
                "as serde_core::de::Deserialize>::deserialize::__Visitor>")
            and demangle(names[272])=="<alloc::raw_vec::RawVec<alloy_eips::eip4895::Withdrawal>>::grow_one"
            and names[334]==names[411]=="_rjem_je_sdallocx" and names[419]=="_Unwind_Resume","roles")
    return body,links,table,methods,names


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    directory = base/ALLOY
    manifest = pinned(directory/"MANIFEST.sha256","b11f4fc2e42588afc7a3c097da0a7105b40070eaf5c7eb56f39c7717d3afd101")
    for line in manifest.decode().splitlines():
        h,path = line.split("  ")
        pinned(directory/path,h)
    alloy = json.loads((directory/"census.json").read_bytes())["records"]
    blob = (directory/"bodies.bin").read_bytes()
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


    pinned(base/"RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs",
           "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789")
    require(frames[0x635de30]==0x635de30+165 and digest(read(".text",0x635de30,165))==
            "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61","deallocation")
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

    body,links,table,methods,names = collect(base,objects)
    n = len(body)
    rel = fields(links)
    domain = sorted(q for q,e in frames.items() if e==q+n)
    scores = {q:compare(body,read(".text",q,n),rel) for q in domain}
    require(len(domain)==57 and [q for q,c in scores.items() if c["relocation_qualified"]]==list(CASES),
            "all same-length FDEs")
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    roles = ["field table",demangle(names[158]),"Withdrawal",demangle(names[210]),
             demangle(names[272]),names[334],names[411],names[419]]
    peers = [audit["site"](elf,*CASES,r,name) for r,name in zip(rel,roles)]
    require([p["result"] for p in peers]==["no-fde","displacement-only","no-fde",
            "fde-size-differs"]+4*["same-address"],"retain the unequal helper")
    rows = []
    for v,(ix,dx,caller,size,tab,tag,next_element,reader,extent) in CASES.items():
        prev = old[ix]
        off = prev["source_offset"]
        before = archive[off:off+n]
        target = read(".text",v,n)
        prior = compare(before,target,prev["relocations"])
        require(prev["id"]==f"node115-i3929-hse-{v:x}" and prev["start"]==v
                and prev["end"]==frames[v]==v+n and prev["source_body_sha256"]==digest(before)
                and prev["target_body_sha256"]==digest(target) and prev["relocations"]==rel
                and prior["non_relocation_difference_offsets"]==[186,192]
                and [(p,a,b) for p,(a,b) in enumerate(zip(before,body)) if a!=b]==[(186,4,10),(192,2,4)],
                "archived field count and name length")
        record = alloy[dx]
        src = record["source_offset"]
        require(record["start"]==v and record["end"]==v+n and record["crate"]=="serde_core"
                and record["build"]=="json16" and record["relocations"]==rel
                and record["source_body_sha256"]==digest(body) and blob[src:src+n]==body
                and record["target_body_sha256"]==digest(target),"archived alloy candidate")
        result = scores[v]
        require(not result["raw_equal"] and result["raw_equal_bytes"]==prior["raw_equal_bytes"]+2
                and result["equal_non_relocation_bytes"]==391,"fresh comparison")
        require(frames[caller]==caller+size and call(caller,194)==v,"direct caller")
        operands = [tab,next_element,tag,reader,0x64e6048,0x64df4a0,0x64df4a0,plt]
        require([address(v,p) for p in names]==operands and call(v,158)==next_element
                and call(v,210)==reader and call(v,419)==plt and slots[address(v,272)]==0x43bc3d0
                and slots[address(v,334)]==slots[address(v,411)]==0x635de30,"routing")
        require(read(".data.rel.ro",tab,64)==table and read(".rodata",tag,10)==b"Withdrawal",
                "native struct name and sizes")
        pointers = [slots[tab+16*i] for i in range(4)]
        require([read(".rodata",a,len(key)) for a,key in zip(pointers,KEYS)]==list(KEYS)
                and pointers==[tag+10,tag+15,tag+29,tag+36],"native key table")
        helpers = []
        for p,site,sz in [(158,next_element,303),(210,reader,extent),(272,0x43bc3d0,100)]:
            raw,edges = methods[names[p]]
            require(frames[site]==site+sz,"child extent")
            child = read(".text",site,sz)
            check = None
            if sz==len(raw):
                check = compare(raw,child,fields(edges))
                require(check["relocation_qualified"],"child comparison")
            else:
                require(p==210 and len(raw)==2976 and sz==3058,"retain mismatching reader")
            helpers.append(dict(offset=p,start=site,size=sz,sha256=digest(child),source_size=len(raw),
                                source_sha256=digest(raw),comparison=check))
        # The second child is longer. Both retain the complete independent
        # duplicate/missing-key diagnostics for exactly the same four fields.
        diagnostics = []
        for pos,j in [(2350,2),(2600,3),(2623,1),(2646,2),(2669,0),(2724,0),(2750,1),(2776,3)]:
            p = pos+extent-2976
            require(read(".text",reader+p,3)==b"\x48\x8d\x05","key LEA")
            loc = address(reader,p+3)
            require(read(".rodata",loc,len(KEYS[j]))==KEYS[j]
                    and read(".text",reader+p+12,9)==b"\x48\xc7\x44\x24\x28"+struct.pack("<I",len(KEYS[j])),
                    "diagnostic field")
            diagnostics.append([p,loc,KEYS[j].decode()])
        for pos,marker in [(2393,b"\x0fmissing field "+b"\x60\xc0\x01\x60\0"),
                           (2712,b"\x11duplicate field "+b"\x60\xc0\x01\x60\0")]:
            p = pos+extent-2976
            loc = address(reader,p+3)
            require(read(".text",reader+p,3)==b"\x48\x8d\x3d"
                    and read(".rodata",loc,len(marker))==marker,"diagnostic format")
            diagnostics.append([p,loc,marker.hex()])
        rows.append(dict(start=v,end=v+n,id=prev["id"],previous_index=ix,phase=1,
                         previous_sha256=digest(before),previous_comparison=prior,
                         alloy_index=dx,source_offset=0,source_symbol=ROLE,
                         source_body_sha256=digest(body),target_body_sha256=digest(target),relocations=rel,
                         comparison=result,caller=[caller,size,194],operands=operands,
                         keys=pointers,helpers=helpers,diagnostics=diagnostics))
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

    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=rows,peer_checks=peers,
                  domain=domain,scores=[[s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])]
                                        for s in scores.values()])
    print("node #115",TARGET,"two Alloy Withdrawal Vec visitors among 57 equal-length FDEs")
    print("2 HSE1 rows, 780 to 784 of 846 raw, 782/782 literals, 16 unresolved fields")
    print("Two callers, two four-key tables, 20 diagnostics, unequal 3058-byte reader retained")
    print("Rejected 782 corruptions, 16 missing operands, 16 reference changes and 4 shifted starts")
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
