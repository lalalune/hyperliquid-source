"""Recover the two signed authorization list visitors and verify their distinct native readers."""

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

L = "SignedAuthorizationWire"
KEYS = {L: (b"chainId", b"address", b"nonce", b"yParity", b"r", b"s")}
CASES = {L: [
    (0x267ffd0,1045,0x1e31470,514,0x642e240,0x5eb327,0x1efca80,4312),
    (0x38a3fd0,1465,0x3fc63d0,565,0x648d9d8,0x7d35a6,0x401f5f0,4367),
]}
SITES = {L: (81,216,270,278,400,461,534,542)}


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


def collect(base,objects,pattern):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    data = {}
    for path in sorted(objects.glob(pattern)):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if not sec or not n:
                continue
            if k==1 and n in (23,96) and name.startswith("anon."):
                data[name] = obj,fn
            if k!=2 or not (any(t in name for t in KEYS) or "has_next_element" in name):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,parser["name"](obj,s)) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links
    return methods,data


def pick(group,label,crate):
    methods,data = group
    item = crate+"::"+label
    role = ("<<alloc::vec::Vec<_> as serde_core::de::Deserialize>::deserialize::"
            f"VecVisitor<{item}> as serde_core::de::Visitor>"
            "::visit_seq::<serde_json::de::SeqAccess<serde_json::read::StrRead>>")
    key, = [n for n in methods if "VecVisitor" in n and "visit_seq" in n and demangle(n)==role]
    body,links = methods[key]
    pos = SITES[label]
    require(len(body)==pos[-1]+4 and [(p,k) for p,k,a,n in links]==list(zip(pos,[2,4,2,4,9,9,9,4]))
            and all(a==-4 and body[p:p+4]==bytes(4) for p,k,a,n in links),"whole unlinked function")
    names = [n for p,k,a,n in links]
    obj,sym = data[names[2]]
    require(obj.symbol_bytes(sym)==label.encode(),"compiler struct name")
    obj,sym = data[names[0]]
    table = obj.symbol_bytes(sym)
    require(table==b"".join(struct.pack("<QQ",0,len(k)) for k in KEYS[label])
            and [(p,k,a,obj.symbol_bytes(t)) for p,k,a,t in obj.rels(sym[2])]
            ==[(i*16,1,0,s) for i,s in enumerate(KEYS[label])],"compiler key table")
    alloc = "_rjem_je_sdallocx"
    require(demangle(names[1]).endswith("has_next_element::<serde_json::read::StrRead>")
            and demangle(names[3]).endswith(f"deserialize_struct::<<{item} as "
                "serde_core::de::Deserialize>::deserialize::__Visitor>")
            and demangle(names[4])==f"<alloc::raw_vec::RawVec<{item}>>::grow_one"
            and names[5]==names[6]==alloc and names[7]=="_Unwind_Resume","roles")
    return role,body,fields(links),table,names


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    pinned(base/"RE-011-alt-evm-decoders/harness/l/src/lib.rs",
           "f14f28b3c09d7c629686a6fdf435f461932ac9ae962f2b9be0faba86ae2ebdd6")
    directory = base/ALLOY
    manifest = pinned(directory/"MANIFEST.sha256","b11f4fc2e42588afc7a3c097da0a7105b40070eaf5c7eb56f39c7717d3afd101")
    for line in manifest.decode().splitlines():
        h,path = line.split("  ")
        pinned(directory/path,h)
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

    from capstone import Cs,CS_ARCH_X86,CS_MODE_64
    from capstone.x86_const import X86_OP_MEM,X86_REG_RIP
    cap = Cs(CS_ARCH_X86,CS_MODE_64)
    cap.detail = True
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    group = collect(base,objects,"alloy_codecs-*.rcgu.o")
    rows = []
    peers = []
    produced = b""
    domains = {}
    for label,cases in CASES.items():
        role,body,rel,table,names = pick(group,label,"deps_alloy_serde")
        n = len(body)
        pos = SITES[label]
        domain = sorted(q for q,e in frames.items() if e==q+n)
        scores = {q:compare(body,read(".text",q,n),rel) for q in domain}
        starts = [case[0] for case in cases]
        require(len(domain)==53 and
                [q for q,c in scores.items() if c["relocation_qualified"]]==starts,"equal-size FDEs")
        domains[label] = dict(starts=domain,scores=[
            [s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])] for s in scores.values()])
        roles = ["field table",demangle(names[1]),label,demangle(names[3]),demangle(names[4]),*names[5:]]
        checks = [audit["site"](elf,*starts,r,name) for r,name in zip(rel,roles)]
        require([p["result"] for p in checks]==["no-fde","displacement-only","no-fde",
                "fde-size-differs"]+4*["same-address"],"retain unequal helpers")
        peers.append(checks)
        for i,(v,ix,caller,size,tab,tag,reader,extent) in enumerate(cases):
            prev = old[ix]
            off = prev["source_offset"]
            before = archive[off:off+n]
            target = read(".text",v,n)
            prior = compare(before,target,prev["relocations"])
            require(prev["id"]==f"node115-i3929-hse-{v:x}" and prev["start"]==v
                    and prev["end"]==frames[v]==v+n and prev["source_body_sha256"]==digest(before)
                    and prev["target_body_sha256"]==digest(target) and prev["relocations"]==rel
                    and prior["non_relocation_difference_offsets"]==[254,260]
                    and [(p,a,b) for p,(a,b) in enumerate(zip(before,body)) if a!=b]==[(254,5,23),(260,2,6)],
                    "archived name length and key count")
            result = scores[v]
            require(not result["raw_equal"] and result["raw_equal_bytes"]==prior["raw_equal_bytes"]+2
                    and result["equal_non_relocation_bytes"]==n-32,"fresh comparison")
            require(frames[caller]==caller+size and call(caller,194)==v,"direct caller")
            step = (0x1dbe700,0x3f4cb30)[i]
            growth = 0x64e6018
            grow = 0x43bcc90
            operands = [tab,step,tag,reader,growth,0x64df4a0,0x64df4a0,plt]
            require([address(v,p) for p in pos]==operands and call(v,pos[1])==step
                    and call(v,pos[3])==reader and call(v,pos[7])==plt and slots[growth]==grow
                    and slots[address(v,pos[5])]==slots[address(v,pos[6])]==0x635de30,"routing")
            require(read(".data.rel.ro",tab,96)==table and read(".rodata",tag,len(label))==label.encode(),
                    "native struct name and sizes")
            keys = KEYS[label]
            pointers = [slots[tab+16*j] for j in range(6)]
            require([read(".rodata",a,len(key)) for a,key in zip(pointers,keys)]==list(keys),"native keys")
            helpers = []
            for edge,site,sz in [(1,step,303),(3,reader,extent),(4,grow,100)]:
                raw,edges = group[0][names[edge]]
                require(frames[site]==site+sz,"helper FDE")
                child = read(".text",site,sz)
                check = None
                if sz==len(raw):
                    check = compare(raw,child,fields(edges))
                    require(check["relocation_qualified"],"whole typed helper")
                else:
                    require(edge==3 and i==1 and len(raw)==cases[0][-1],"keep helper mismatch")
                helpers.append(dict(offset=pos[edge],start=site,size=sz,sha256=digest(child),
                                    source_size=len(raw),source_sha256=digest(raw),
                                    comparison=check))
            # Check the typed Serde call sites in both copies. The second copy
            # gains 55 bytes between the nonce read and the second yParity read.
            kind = {
                "ruint::Uint<256": ((528,1835,2080,2183,3548,3638),(0x29ff420,0x43c5390)),
                "ruint::Uint<64": ((2026,2738),(0x29ffb40,0x43c4dd0)),
                "FixedBytes<20": ((2373,2614),(0x298d2f0,0x3d41ee0)),
                "PhantomData<u8>": ((2506,3189),(0x1df1480,0x3f86140)),
            }
            actual = []
            references = {p:demangle(key) for p,ty,add,key in group[0][names[3]][1] if ty==4}
            for kind_name,(positions,addresses) in kind.items():
                require([p for p,symbol in references.items() if kind_name in symbol]==list(positions),
                        "compiler reader role")
                address_i = addresses[i]
                for p in positions:
                    place = p + (55 if i and p>=3189 else 0)
                    require(call(reader,place)==address_i and address_i in frames,"reader direct call")
                    actual.append(dict(compiler_offset=p,offset=place,role=references[p],
                                       start=address_i,end=frames[address_i]))
            helpers[1].update(typed_calls=actual)
            # Follow the actual RIP-relative LEAs independently in every reader.
            diagnostics = []
            for ins in cap.disasm(read(".text",reader,extent), reader):
                if ins.mnemonic!="lea":
                    continue
                for op in ins.operands:
                    if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:
                        continue
                    loc = ins.address+ins.size+op.mem.disp
                    section = parts[".rodata"]
                    if section["address"]<=loc<section["address"]+section["size"]-24:
                        diagnostics.append((ins.address-reader,loc))
            labels = (keys[0],keys[1],keys[3],keys[4],keys[5],b"\x0fmissing field \x60\xc0\x01\x60\0",
                      keys[4],keys[2],keys[0],keys[5],keys[1],keys[3],
                      b"\x11duplicate field \x60\xc0\x01\x60\0",keys[2])
            require(len(diagnostics)==14 and all(read(".rodata",a,len(k))==k for (_,a),k
                    in zip(diagnostics,labels)),"all key and format references")
            # The typed origin of the first reader is also corroborated by its entire caller.
            parent, = [name for name in group[0] if "deserialize_seq" in name and "VecVisitor" in name
                       and label in name and "StrRead" in name]
            parent_body,parent_edges = group[0][parent]
            require(len(parent_body)==514 and [p for p,k,a,s in parent_edges if k==4 and
                    demangle(s)==role]==[194],"compiler caller role")
            caller_comparison = None
            if size==len(parent_body):
                caller_comparison = compare(parent_body,read(".text",caller,size),fields(parent_edges))
                require(caller_comparison["relocation_qualified"],"native caller")
            else:
                require(i==1 and size==565,"retain unequal caller")
            rows.append(dict(start=v,end=v+n,id=prev["id"],previous_index=ix,phase=1,
                             previous_sha256=digest(before),previous_comparison=prior,label=label,
                             source_offset=len(produced),source_symbol=role,source_body_sha256=digest(body),
                             target_body_sha256=digest(target),relocations=rel,comparison=result,
                             caller=[caller,size,194],caller_comparison=caller_comparison,
                             caller_symbol=demangle(parent),caller_source_sha256=digest(parent_body),
                             operands=operands,keys=pointers,helpers=helpers,
                             diagnostics=diagnostics))
            skip = {p+j for p in pos for j in range(4)}
            for j in range(n):
                if j not in skip:
                    changed = bytearray(body)
                    changed[j] ^= 1
                    require(not compare(bytes(changed),target,rel)["relocation_qualified"],"byte change")
            for j,p in enumerate(pos):
                require(not compare(body,target,rel[:j]+rel[j+1:])["relocation_qualified"],"omission")
                altered = bytearray(target)
                altered[p] ^= 1
                require(compare(body,altered,rel)["relocation_qualified"] and
                        v+p+4+struct.unpack_from("<i",altered,p)[0]!=operands[j],"reference change")
            for t in (v-1,v+1):
                require(not compare(body,read(".text",t,n),rel)["relocation_qualified"],"shifted start")
        produced += body
    report = dict(target_sha256=TARGET,source_sha256=digest(produced),records=rows,
                  peer_checks=peers,domains=domains)
    require([r["comparison"]["raw_equal_bytes"] for r in rows]==[514,516],"raw counts")
    print("node #115",TARGET,"2 signed authorization visitors in 53 same-size trials.")
    print("2 previous HSE rows, 1026 to 1030 of 1092 raw, 1028/1028 literals, 16 unplaced fields")
    print("2 callers, 2 six-key tables, 28 diagnostics, 24 typed child calls")
    print("First child agrees at 4000/4312 raw. The second caller and child differ in length.")
    print("Rejected 1028 corruptions, 16 missing operands, 16 reference changes and 4 shifts")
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

