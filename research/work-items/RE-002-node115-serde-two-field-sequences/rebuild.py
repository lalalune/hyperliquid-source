"""Recover typed JSON sequence visitors and check their two-field element readers."""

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

C = "CWithdrawal"
S = "SubBuilder"
L = "L1ToEvmNativeTokenTransfer"
KEYS = {C:(b"user",b"wei"), S:(b"b",b"s"), L:(b"wei",b"user")}
CASES = {
    C: [
        (0x2680af0,1046,0x1e3c730,514,0x643b428,0x5f71ef,0x1e4d380,2297,223),
        (0x38a5ba0,1466,0x3fc89c0,565,0x6468cc8,0x79db79,0x3fe6960,2354,227)],
    S: [
        (0x2684070,1047,0x1e3b810,514,0x6450cc8,0x616d67,0x1ea1a00,2198,158),
        (0x38ac6b0,1469,0x3fbe4e0,565,0x6468588,0x79d591,0x40b1dc0,2203,780)],
    L: [
        (0x2688710,1048,0x1e2f500,511,0x642d2d0,0x5ead59,0x1f64de0,2422,None),
        (0x389cf20,1462,0x3fc98f0,562,0x646e7e0,0x7a1408,0x40cbd40,2487,None)],
}
SITES = {
    C: (73,131,175,183,239,298,370,378),
    S: (73,131,175,183,239,298,370,378),
    L: (75,154,198,206,268,326,399,407),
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
            if k==1 and n in (10,11,26,32) and name.startswith("anon."):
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
    alloc = "_rjem_je_sdallocx" if crate=="deps_alloy_serde" else "_rjem_sdallocx"
    require(demangle(names[1]).endswith("has_next_element::<serde_json::read::StrRead>")
            and demangle(names[3]).endswith(f"deserialize_struct::<<{item} as "
                "serde_core::de::Deserialize>::deserialize::__Visitor>")
            and demangle(names[4])==f"<alloc::raw_vec::RawVec<{item}>>::grow_one"
            and names[5]==names[6]==alloc and names[7]=="_Unwind_Resume","roles")
    return role,body,fields(links),table,names


def corroboration(base):
    c = base/"RE-002-node115-elf-json-struct-readers"
    s = base/"RE-010-alt-trading-state-json-decoders"
    models = json.loads(pinned(c/"records.json",
        "253aacb3cff54da31e05f422c3217e0e1c3a9c08bbf811c877301f5b3bc8f675"))["models"]
    windows = json.loads(pinned(s/"census.json",
        "b1fc7b1567e140ddeb021b9685a6f273d6321b9115f6d6714920c4b2d22ccf12"))["windows"]
    blob = pinned(s/"bodies.bin","e98a11c4c5a4aa3d35775cba3cd135d2ad43d4a2d0d44baec9a06e66d1c94bde")
    evidence = {}
    for label in (C,S):
        for *_,reader,n,index in CASES[label]:
            if label==C:
                w = models[index]
                require(f"at_{reader:x}::CWithdrawal" in w["role"],"element name")
                body = bytes.fromhex(w["body"])
                fields = [dict(f,width=4) for f in w["fields"]]
            else:
                w = windows[index]
                p = w["offset"]
                body = blob[p:p+n]
                fields = w["relocations"]
                require(w["start"]==reader and w["end"]==reader+n and
                        w["body_sha256"]==digest(body),"trading reader")
            require(len(body)==n,"reader length")
            evidence[reader] = (body,fields)
    return evidence


def generate(base,objects,alloy_objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    pinned(base/"RE-002-i3929-serde-prim-vendor-wave1/harness/Cargo.lock",
           "9205dbc2911e5efd8ca1a7fc61279379ee273612279962574b685a967e6a1ec4")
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
    prior_readers = corroboration(base)
    prim = collect(base,objects,"hl_i3929_spw1_prim-*.rcgu.o")
    alloy = collect(base,alloy_objects,"alloy_codecs-*.rcgu.o")
    alternative = pick(prim,L,"hl_i3929_spw1_prim")
    rows = []
    peers = []
    produced = b""
    domains = {}
    for label,cases in CASES.items():
        group = alloy if label==L else prim
        role,body,rel,table,names = pick(group,label,"deps_alloy_serde" if label==L else "hl_i3929_spw1_prim")
        n = len(body)
        pos = SITES[label]
        domain = sorted(q for q,e in frames.items() if e==q+n)
        scores = {q:compare(body,read(".text",q,n),rel) for q in domain}
        starts = [case[0] for case in cases]
        require(len(domain)==(75 if label==L else 93) and
                [q for q,c in scores.items() if c["relocation_qualified"]]==starts,"equal-size FDEs")
        domains[label] = dict(starts=domain,scores=[
            [s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])] for s in scores.values()])
        roles = ["field table",demangle(names[1]),label,demangle(names[3]),demangle(names[4]),*names[5:]]
        checks = [audit["site"](elf,*starts,r,name) for r,name in zip(rel,roles)]
        require([p["result"] for p in checks]==["no-fde","displacement-only","no-fde",
                "fde-size-differs"]+4*["same-address"],"retain unequal helpers")
        peers.append(checks)
        for i,(v,ix,caller,size,tab,tag,reader,extent,index) in enumerate(cases):
            prev = old[ix]
            off = prev["source_offset"]
            before = archive[off:off+n]
            target = read(".text",v,n)
            prior = compare(before,target,prev["relocations"])
            diff = 182 if label==L else 159
            require(prev["id"]==f"node115-i3929-hse-{v:x}" and prev["start"]==v
                    and prev["end"]==frames[v]==v+n and prev["source_body_sha256"]==digest(before)
                    and prev["target_body_sha256"]==digest(target) and prev["relocations"]==rel
                    and prior["non_relocation_difference_offsets"]==[diff]
                    and [(p,a,b) for p,(a,b) in enumerate(zip(before,body)) if a!=b]==[(diff,4,len(label))],
                    "archived struct name length")
            result = scores[v]
            require(not result["raw_equal"] and result["raw_equal_bytes"]==prior["raw_equal_bytes"]+1
                    and result["equal_non_relocation_bytes"]==n-32,"fresh comparison")
            require(frames[caller]==caller+size and call(caller,194)==v,"direct caller")
            step = (0x1dbe700,0x3f4cb30)[i]
            growth = {C:0x64e6140,S:0x64e6030,L:0x64e6180}[label]
            grow = 0x43bbe90 if label==L else 0x43bbe20
            operands = [tab,step,tag,reader,growth,0x64df4a0,0x64df4a0,plt]
            require([address(v,p) for p in pos]==operands and call(v,pos[1])==step
                    and call(v,pos[3])==reader and call(v,pos[7])==plt and slots[growth]==grow
                    and slots[address(v,pos[5])]==slots[address(v,pos[6])]==0x635de30,"routing")
            require(read(".data.rel.ro",tab,32)==table and read(".rodata",tag,len(label))==label.encode(),
                    "native struct name and sizes")
            keys = KEYS[label]
            pointers = [slots[tab+16*j] for j in range(2)]
            require([read(".rodata",a,len(key)) for a,key in zip(pointers,keys)]==list(keys),"native keys")
            helpers = []
            for edge,site,sz in [(1,step,303),(3,reader,extent),(4,grow,100)]:
                raw,edges = group[0][names[edge]]
                require(frames[site]==site+sz,"helper FDE")
                child = read(".text",site,sz)
                check = None
                witness = None
                if edge==3 and label!=L:
                    sample,layout = prior_readers[reader]
                    witness = compare(sample,child,layout)
                    require(witness["relocation_qualified"],"prior reader comparison")
                if sz==len(raw):
                    check = compare(raw,child,fields(edges))
                    require(check["relocation_qualified"],"whole typed helper")
                else:
                    require(edge==3 and i==1 and len(raw)==cases[0][-2],"keep helper mismatch")
                helpers.append(dict(offset=pos[edge],start=site,size=sz,sha256=digest(child),
                                    source_size=len(raw),source_sha256=digest(raw),
                                    comparison=check,archived_index=index if witness else None,
                                    archived_comparison=witness))
            if label==L:
                # Do not accept an unlinked alias solely because the parent matches.
                wrong = prim[0][alternative[4][3]][0]
                require(alternative[1:4]==(body,rel,table) and len(wrong)==2698!=extent,
                        "negative primitive-types alias")
                role_map = {p:demangle(name) for p,k,a,name in alloy[0][names[3]][1]
                            if p in (521,1382,1486,1568)}
                amount = (0x29ff420,0x43c5390)[i]
                user = (0x298d2f0,0x3d41ee0)[i]
                require(role_map[521]==role_map[1382] and "ruint::Uint<256" in role_map[521]
                        and role_map[1486]==role_map[1568] and "FixedBytes<20" in role_map[1486]
                        and call(reader,521)==call(reader,1382)==amount
                        and call(reader,1486)==call(reader,1568)==user
                        and frames[amount]-amount==1539 and frames[user]-user==(1650 if i else 1719),
                        "Alloy payload witnesses")
                helpers[1].update(alternative=alternative[0],wrong_reader_size=len(wrong),
                                  wrong_reader_sha256=digest(wrong),roles=role_map,
                                  amount=amount,user=user)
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
            labels = (keys[0],keys[1],b"\x0fmissing field \x60\xc0\x01\x60\0",
                      keys[1 if label==L else 0],keys[0 if label==L else 1],
                      b"\x11duplicate field \x60\xc0\x01\x60\0")
            require(len(diagnostics)==6 and all(read(".rodata",a,len(k))==k for (_,a),k
                    in zip(diagnostics,labels)),"all key and format references")
            rows.append(dict(start=v,end=v+n,id=prev["id"],previous_index=ix,phase=1,
                             previous_sha256=digest(before),previous_comparison=prior,label=label,
                             source_offset=len(produced),source_symbol=role,source_body_sha256=digest(body),
                             target_body_sha256=digest(target),relocations=rel,comparison=result,
                             caller=[caller,size,194],operands=operands,keys=pointers,helpers=helpers,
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
    print("node #115",TARGET,"6 typed sequence visitors. 93 + 93 + 75 same-size trials.")
    print("6 previous HSE rows, 2158 to 2164 of 2350 raw, 2158/2158 literals, 48 unplaced fields")
    print("6 callers, 6 tables, 36 diagnostics. Three unequal children retained.")
    print("Wrong primitive-types alias rejected. Alloy StrRead reader agrees at 2221/2422 raw.")
    print("Rejected 2158 corruptions, 48 missing operands, 48 reference changes and 12 shifts")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),
            "bodies.bin":produced}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--alloy",type=Path,required=True)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects,args.alloy).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()

