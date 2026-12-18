"""Verify public Alloy transaction hashes and an EIP-4844 encoder on Linux x86-64 #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile

from build import ARCHIVES, CASES, FILES, HERE, JEM_SHA, VERSIONS, digest, pinned

ITEMS = Path("research/work-items")
path = ITEMS/"RE-002-node115-tokio-error-vtables/compare.py"
pinned(path,"ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")
spec = importlib.util.spec_from_file_location("vt",path)
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)

ROLES = {
    "BLOB":       (4844,0x43296b0,0x432a470,0x142b800,0x142aee0),
    "AUTHORIZED": (7702,0x4329a20,0x43292b0,0x1428d10,0x1428460),
    "DYNAMIC":    (1559,0x4329d90,0x43294b0,0x142dc20,0x142d420),
    "ACCESS":     (2930,0x432a100,0x43290b0,0x14301f0,0x142faa0),
}
HASH = "tx_hash_with_type"
SIGNED = "rlp_encode_signed"
TYPED = "eip2718_encode_with_type"
LENGTH = "rlp_encoded_fields_length"
FIELDS = "rlp_encode_fields"
POSITIONS = {
    0x63f6008: ("keccak-asm","0.1.8","src/state.rs",113,40),
    0x6486770: ("alloy-consensus","2.1.1","src/transaction/rlp.rs",42,13),
    0x6487de0: ("alloy-rlp","0.3.16","src/header.rs",170,9),
    0x6486788: ("alloy-consensus","2.1.1","src/transaction/rlp.rs",62,9),
}
CALLS = {
    "KECCAK_ASM_SHA3_absorb":0x633a380, "KECCAK_ASM_SHA3_squeeze":0x633a460,
    "_rjem_je_malloc":0x6355830, "_rjem_je_sdallocx":0x635de30,
    "handle_error":0x141e264, "panic_const_add_overflow":0x1681da0, "panic_const_sub_overflow":0x1681e40,
}


def classify(name):
    for method in (HASH,SIGNED,TYPED,LENGTH,FIELDS):
        if "alloy_consensus" in name and f"{len(method)}{method}17h" in name:
            return method
    if "ruint7support9alloy_rlp" in name and "6encode17h" in name:
        return "uint"


def compiler(root,meta):
    paths = sorted(root.glob("*.o"))
    assert {p.name:digest(p.read_bytes()) for p in paths} == meta["objects"]
    data = (root/"alloy.merged").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
    found = vt.objects(paths,classify)
    symbols = {m["symbol"]:(m,b) for m,b in found}
    assert len(symbols) == len(found)
    code,methods = {},{}

    def bind(key,symbol,method):
        m,b = symbols[symbol]
        assert m["family"] == method and m["section"] == ".text."+symbol
        assert elf.get_section_by_name(m["section"]).data() == b
        assert symbol not in {v["symbol"] for v in methods.values()}
        m.update(length=len(b),body_sha256=digest(b))
        code[key],methods[key] = b,m

    for role,(eip,_,_,_,_) in ROLES.items():
        signed = "SIGNED_"+role
        for key,method in ((role,HASH),(signed,TYPED if role == "BLOB" else SIGNED)):
            refs = elf.get_section_by_name(".rela.data.rel.ro."+key)
            rel, = refs.iter_relocations()
            symbol = elf.get_section(refs["sh_link"]).get_symbol(rel["r_info_sym"])
            assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (0,1,0)
            bind(key,symbol.name,method)
        h = methods[role]["relocations"]
        r = methods[signed]["relocations"]
        assert len(r) == 6
        assert h[0]["symbol"] == r[0]["symbol"]
        assert sum(f["symbol"] == methods[signed]["symbol"] for f in h) == 1
        for f,prefix,method in ((r[0],"LEN_",LENGTH),(r[1],"ENC_",FIELDS)):
            assert f"eip{eip}..TxEip{eip}" in f["symbol"]
            bind(prefix+role,f["symbol"],method)
        assert r[2]["symbol"] == r[3]["symbol"]
        if "uint" not in methods:
            bind("uint",r[2]["symbol"],"uint")
        assert r[2]["symbol"] == methods["uint"]["symbol"]
    return code,dict(methods=methods,merged_sha256=digest(data)),elf


def location(elf,section):
    assert section.name.startswith(".data.rel.ro.") and section["sh_size"] == 24
    size,line,col = struct.unpack_from("<QII",section.data(),8)
    locator = elf.get_section_by_name(".rela"+section.name)
    r, = locator.iter_relocations()
    sym = elf.get_section(locator["sh_link"]).get_symbol(r["r_info_sym"])
    start = sym["st_value"] + r["r_addend"]
    data = elf.get_section(sym["st_shndx"]).data()
    assert (r["r_offset"],r["r_info_type"]) == (0,1)
    assert 0 <= start < start+size <= len(data)
    return data[start:start+size].decode(),line,col


def imports(target):
    elf = ELFFile(io.BytesIO(target.raw))
    sym = elf.get_section_by_name(".dynsym")
    external = {}
    for name in (".rela.dyn",".rela.plt"):
        for r in elf.get_section_by_name(name).iter_relocations():
            if r["r_info_type"] in (6,7):
                external[r["r_offset"]] = sym.get_symbol(r["r_info_sym"]).name
    return elf.get_section_by_name(".plt"),external


def rip(b,u,p):
    return u+p+4+struct.unpack_from("<i",b,p)[0]


def vtable(target,elf,section,va):
    assert va == 0x64851b8 and section["sh_size"] == 376
    assert section.data()[8:24] == target.read(target.dr,va+8,16) == struct.pack("<QQ",24,8)
    refs = elf.get_section_by_name(".rela"+section.name)
    sym = elf.get_section(refs["sh_link"])
    slots = []
    functions = {(s["st_shndx"],s["st_value"]):s for s in sym.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
    for r in refs.iter_relocations():
        off = r["r_offset"]
        assert r["r_info_type"] == 1
        ref = sym.get_symbol(r["r_info_sym"])
        sec = elf.get_section(ref["st_shndx"])
        at = ref["st_value"] + r["r_addend"]
        func = functions[ref["st_shndx"],at]
        assert sec.name == ".text."+func.name
        local = sec.data()[at:at+func["st_size"]]
        u = target.rel[va+off]
        if off == 0:
            assert "drop_in_place" in sec.name and "Vec$LT$u8" in sec.name
        else:
            assert "BufMut" in sec.name
        assert len(local) == func["st_size"] > 0
        native = target.body(u)
        slots.append([off,len(local),len(native),sum(x == y for x,y in zip(local,native)),u])
    assert [r[0] for r in slots] == [0,*range(24,376,8)]
    assert [s for s in slots if s[1]!=s[2]] == [[o,47,74,4,0x43bdc90] for o in (72,80)]
    assert [s[0] for s in slots if s[1]==s[2]==s[3]] == [24,40]
    return dict(vtable=va,size=24,alignment=8,slots=slots)


def observe(target,elf,method,u,expected,imp):
    plt,external = imp
    b = target.body(u)
    refs = elf.get_section_by_name(".rela"+method["section"])
    symbols = elf.get_section(refs["sh_link"])
    out = []
    for field,rel in zip(method["relocations"],refs.iter_relocations(),strict=True):
        p,k,name = field["offset"],field["kind"],field["symbol"]
        sym = symbols.get_symbol(rel["r_info_sym"])
        assert (p,k,field["addend"]) == (rel["r_offset"],rel["r_info_type"],rel["r_addend"])
        assert field["width"] == 4 and field["addend"] == -4
        va = rip(b,u,p)
        edge = dict(offset=p)
        if k == 2:
            assert b[p-2] == 0x8d and sym["st_value"] == 0
            sec = elf.get_section(sym["st_shndx"])
            if va == 0x64851b8:
                edge.update(vtable(target,elf,sec,va))
            else:
                package,version,source,line,col = POSITIONS[va]
                path,x,y = location(elf,sec)
                assert path.endswith(f"{package}-{version}/{source}") and (x,y) == (line,col)
                n,j,q = struct.unpack("<QII",target.read(target.dr,va+8,16))
                native = target.read(target.ro,target.rel[va],n)
                assert native.endswith(f"z_vendor/{package}/{source}".encode()) and (j,q) == (line,col)
                edge.update(location=va,path=f"{package}/{source}",position=[x,y])
        elif k == 4 and name == "_Unwind_Resume":
            stub = target.read(plt,va,6)
            slot = rip(stub,va,2)
            assert b[p-1] == 0xe8 and stub[:2] == b"\xff\x25" and external[slot] == name
            edge.update(plt=va,slot=slot,imported=name)
        elif k == 9 and name in ("memcpy","memset"):
            assert b[p-2:p] == b"\xff\x15" and external[va] == name
            edge.update(slot=va,imported=name)
        else:
            if k == 9:
                assert b[p-2:p] == b"\xff\x15"
                dest = target.rel[va]
                edge["slot"] = va
            else:
                assert k == 4 and b[p-1] == 0xe8
                dest = va
            if name in expected:
                assert dest == expected[name]
            else:
                label, = [s for s in CALLS if name.endswith(s)]
                assert dest == CALLS[label]
            native = target.body(dest)
            edge.update(callee=dest,length=len(native),target_sha256=digest(native))
        out.append(edge)
    return out


def binding(target,hash_site,encoder,length,fields):
    h,b = target.body(hash_site),target.body(encoder)
    blob = len(h) == 872
    return (target.rel[rip(h,hash_site,31)] == length and
            rip(h,hash_site,411+blob) == encoder and
            target.rel[rip(b,encoder,43 if blob else 28)] == length and
            target.rel[rip(b,encoder,424 if blob else 411)] == fields)


def inspect(root):
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    imp = imports(target)
    inputs = json.loads((root/"inputs.json").read_bytes())
    assert inputs["archives"] == ARCHIVES and inputs["files"] == FILES
    assert inputs["allocator_sha256"] == JEM_SHA
    builds,controls = {},[]
    for version in VERSIONS:
        builds[version] = {}
        for tag in CASES:
            meta = inputs["builds"][version]["cases"][tag]
            parts,local,graph = compiler(root/version/tag,meta)
            builds[version][tag] = local
            lengths = []
            for role in ROLES:
                item = local["methods"][role]
                names = [f["symbol"] for f in item["relocations"]]
                base = 871 if version == "0.1.8" else 633
                size = base+(role == "BLOB")+4*(tag == "single")
                assert len(parts[role]) == size
                lengths.append(size)
                if version == "0.1.8":
                    assert names.count("KECCAK_ASM_SHA3_absorb") == 2
                    assert names.count("KECCAK_ASM_SHA3_squeeze") == 1
                else:
                    assert not any("KECCAK_ASM_SHA3" in name for name in names)
                    assert sum("keccak_asm7backend" in name for name in names) == 4
            print(version,tag,"hash lengths",*lengths)
            if version == "0.1.8" and tag == "multi":
                code,methods,elf = parts,local["methods"],graph
            else:
                controls.append(dict(version=version,variant=tag,lengths=lengths,
                                     hashes={role:digest(parts[role]) for role in ROLES}))
    addresses = {"uint":0x144f4e0}
    for role,(_,h,s,l,e) in ROLES.items():
        addresses.update({role:h,"SIGNED_"+role:s,"LEN_"+role:l,"ENC_"+role:e})
    expected = {methods[k]["symbol"]:a for k,a in addresses.items()}
    assert len(expected) == 17
    selected = [*ROLES,"SIGNED_BLOB"]
    anchors,rows,packed = [],[],bytearray()
    for key,u in addresses.items():
        if key in selected:
            continue
        native = target.body(u)
        b = code[key]
        details = dict(key=key,start=u,compiler_length=len(b),target_length=len(native),
                       source_sha256=digest(b),target_sha256=digest(native))
        assert len(b) == len(native)
        fields = vt.bare(methods[key]["relocations"])
        chk = vt.compare(b,native,fields)
        details.update(raw_equal_bytes=chk["raw_equal_bytes"],
                       literal_differences=chk["non_relocation_difference_offsets"])
        assert chk["relocation_qualified"] and (key != "uint" or chk["raw_equal"])
        if key.startswith("SIGNED_"):
            details["observations"] = observe(target,elf,methods[key],u,expected,imp)
        anchors.append(details)
    print("Compared",len(anchors),"non-credit anchors. uint sizes",len(code["uint"]),len(target.body(0x144f4e0)))
    assert len({code[k] for k in ("ACCESS","DYNAMIC","AUTHORIZED")}) == 1
    for role,(_,h,_,_,_) in ROLES.items():
        matches = [name for name,(_,_,s,l,e) in ROLES.items() if binding(target,h,s,l,e)]
        assert matches == [role]
    print("Four unique dispatch routes. Rejected 12 wrong hash and encoder pairings")
    for key in selected:
        method = methods[key]
        u = addresses[key]
        native = target.body(u)
        b = code[key]
        fields = vt.bare(method["relocations"])
        assert len(fields) == (6 if key == "SIGNED_BLOB" else 22)
        assert all(b[f["offset"]:f["offset"]+4] == bytes(4) for f in fields)
        chk = vt.compare(b,native,fields)
        assert chk["relocation_qualified"] and not chk["raw_equal"]
        vt.negative_controls(b,native,fields)
        assert not vt.compare(b,target.read(target.text,u+1,len(b)),fields)["relocation_qualified"]
        edges = observe(target,elf,method,u,expected,imp)
        if key in ROLES:
            assert [e["location"] for e in edges if "location" in e] == list(POSITIONS)
            assert sum("vtable" in e for e in edges) == 1
        else:
            assert [e["location"] for e in edges if "location" in e] == [0x6486770]
        eip = ROLES[key.removeprefix("SIGNED_")][0]
        print(hex(u),key,chk["raw_equal_bytes"],"of",len(native),"raw,",len(fields),"unresolved fields")
        rows.append(dict(id=f"node115-tokio-alloy-hash-{u:x}",role=key,transaction=eip,method=method["family"],
                         start=u,end=target.frames[u],source_offset=len(packed),
                         source_body_sha256=digest(b),target_body_sha256=digest(native),
                         relocations=fields,comparison=chk,observations=edges))
        packed.extend(b)
    assert len(packed) == 4001 and sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 3627
    assert sum(r["comparison"]["non_relocation_bytes"] for r in rows) == 3625
    print("BufMut slots at 72 and 80 retained as negatives, local 47 vs target 74")
    print("Rejected 3625 literal mutations, 94 omissions and five shifts")
    proof = dict(target_sha256=target.sha,archives=ARCHIVES,allocator_sha256=JEM_SHA,anchors=anchors,
                 controls=controls,records=rows,bodies_sha256=digest(packed))
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = pinned(HERE/name,"7b24c1a546dbf70ab57d2ac3f9a2afdc704a703ae6bd89d0851f484ca4e1af08")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
