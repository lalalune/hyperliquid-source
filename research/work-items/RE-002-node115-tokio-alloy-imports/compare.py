"""Verify public Alloy EIP-7702 and EIP-4844 hashes on Linux x86-64 #115."""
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
    "BLOB":(4844,3,0x142b800,0x142aee0),
    "AUTH":(7702,4,0x1428d10,0x1428460),
}
SITES = {
    "AUTH_LEFT":   (0x172e280,0x640dbd8,0x16e0cd0),
    "AUTH_SOLO":   (0x29890a0,0x6443500,0x231e050),
    "AUTH_RIGHT":  (0x59fb2b0,0x64b7ae0,0x5963a10),
    "BLOB_FIRST":  (0x2987e90,0x6443500,0x231e050),
    "BLOB_SECOND": (0x59fad40,0x64b7ae0,0x5963a10),
}
HASH = "tx_hash"
SPECIALIZED = "tx_hash_with_type"
LENGTH = "rlp_encoded_fields_length"
FIELDS = "rlp_encode_fields"
RESERVE = "do_reserve_and_handle"
POSITIONS = {
    0x391: ("keccak-asm","0.1.8","src/state.rs",113,40),
    0x50a: ("alloy-consensus","2.1.1","src/transaction/rlp.rs",42,13),
    0x517: ("alloy-rlp","0.3.16","src/header.rs",170,9),
    0x524: ("alloy-consensus","2.1.1","src/transaction/rlp.rs",62,9),
}
POSITIONS[0x53f] = POSITIONS[0x50a]
CALLS = {
    "KECCAK_ASM_SHA3_absorb":0x633a380, "KECCAK_ASM_SHA3_squeeze":0x633a460,
    "_rjem_je_malloc":0x6355830, "_rjem_je_sdallocx":0x635de30,
    "handle_error":0x141e264, "panic_const_add_overflow":0x1681da0, "panic_const_sub_overflow":0x1681e40,
}


def classify(name):
    for method in (HASH,SPECIALIZED,LENGTH,FIELDS):
        if "alloy_consensus" in name and f"{len(method)}{method}17h" in name:
            return method
    if "raw_vec" in name and RESERVE in name:
        return RESERVE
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
        assert m["family"] == method and m["section"] == (".text.unlikely." if method == RESERVE else ".text.")+symbol
        assert elf.get_section_by_name(m["section"]).data() == b
        assert symbol not in {v["symbol"] for v in methods.values()}
        m.update(length=len(b),body_sha256=digest(b))
        code[key],methods[key] = b,m

    def exported(key):
        refs = elf.get_section_by_name(".rela.data.rel.ro."+key)
        rel, = refs.iter_relocations()
        symbol = elf.get_section(refs["sh_link"]).get_symbol(rel["r_info_sym"])
        assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (0,1,0)
        return symbol.name

    for key in [*SITES,"BLOB_CONTROL","AUTH_MIDDLE"]:
        prefix,package = key.split("_")
        if key == "BLOB_CONTROL":
            package = "LEFT"
        eip = ROLES[prefix][0]
        name = exported(key)
        if (prefix == "BLOB" and package != "LEFT") or key == "AUTH_MIDDLE":
            alias = "TRAIT_"+("CONTROL" if package == "MIDDLE" else package)
            bind("ENTRY_"+key,name,HASH)
            bind(alias,exported(alias),HASH)
            calls = []
            for entry in ("ENTRY_"+key,alias):
                m = methods[entry]
                assert m["object"].startswith("run.lib"+package.lower()+".")
                rel, = m["relocations"]
                assert (m["length"],rel["kind"],rel["offset"]) == (14,4,5)
                calls.append(rel["symbol"].removeprefix(".text."))
            assert calls[0] == calls[1]
            bind(key,calls[0],SPECIALIZED)
        else:
            bind(key,name,HASH)
        assert methods[key]["object"].startswith("run.lib"+package.lower()+".")
        h = methods[key]["relocations"]
        for method in (LENGTH,FIELDS,"uint",RESERVE):
            names = {f["symbol"] for f in h if classify(f["symbol"]) == method}
            name, = names
            if method == RESERVE:
                name = name.removeprefix(".text.unlikely.")
            if method in (LENGTH,FIELDS):
                assert f"eip{eip}..TxEip{eip}" in name
                anchor = method+"_"+prefix
            elif method == RESERVE:
                anchor = "RESERVE_"+package
            else:
                anchor = "uint"
            if anchor not in methods:
                bind(anchor,name,method)
            else:
                assert methods[anchor]["symbol"] == name
        assert sum("KECCAK_ASM_SHA3_absorb" in f["symbol"] for f in h) == 2
        assert sum("KECCAK_ASM_SHA3_squeeze" in f["symbol"] for f in h) == 1
    bind("ACCESS_CONTROL",exported("ACCESS_CONTROL"),HASH)
    assert "TxEip2930" in methods["ACCESS_CONTROL"]["relocations"][0]["symbol"]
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


def vtable(target,path,method,va):
    """Resolve the table in the original object, before ld -r coalesces local sections."""
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    key = method["relocations"][5]["symbol"]
    section = elf.get_section_by_name(key)
    assert section["sh_size"] == 376
    assert section.data()[8:24] == target.read(target.dr,va+8,16) == struct.pack("<QQ",24,8)
    refs = elf.get_section_by_name(".rela"+section.name)
    sym = elf.get_section(refs["sh_link"])
    def slot(name):
        if "BufMut" in name or "drop_in_place" in name:
            return "slot"
    local = {m["section"]:(m,b) for m,b in vt.objects([path],slot)}
    slots,ptrs = [],{}
    for r in refs.iter_relocations():
        off = r["r_offset"]
        assert r["r_info_type"] == 1 and r["r_addend"] == 0
        ref = sym.get_symbol(r["r_info_sym"])
        sec = elf.get_section(ref["st_shndx"])
        u = target.rel[va+off]
        if off == 0:
            assert "drop_in_place" in sec.name and "Vec$LT$u8" in sec.name
        else:
            assert "BufMut" in sec.name
        m,body = local[sec.name]
        native = target.body(u)
        check = vt.compare(body,native,vt.bare(m["relocations"]))
        assert len(body) == len(native) and check["relocation_qualified"]
        slots.append([off,u,len(body),check["raw_equal_bytes"],check["non_relocation_bytes"]])
        if off in (56,72,80):
            ptrs[off] = (u,sec.name)
    assert [r[0] for r in slots] == [0,*range(24,376,8)]
    assert ptrs[72] == ptrs[80]
    assert "9put_slice" in ptrs[56][1] and "6put_i8" in ptrs[72][1]
    return slots,ptrs


def observe(target,elf,method,u,expected,imp,table,ptrs):
    plt,external = imp
    b = target.body(u)
    refs = elf.get_section_by_name(".rela"+method["section"])
    symbols = elf.get_section(refs["sh_link"])
    out = []
    for field,rel in zip(method["relocations"],refs.iter_relocations(),strict=True):
        p,k,name = field["offset"],field["kind"],field["symbol"]
        sym = symbols.get_symbol(rel["r_info_sym"])
        assert (p,k) == (rel["r_offset"],rel["r_info_type"])
        if p not in (0x292,0x299,0x2b1,0x2b8):
            assert rel["r_addend"] == field["addend"]
        assert field["width"] == 4 and field["addend"] == -4
        va = rip(b,u,p)
        edge = dict(offset=p)
        if k == 2:
            assert b[p-2] == 0x8d and sym["st_value"] == 0
            sec = elf.get_section(sym["st_shndx"])
            if p == 0x249:
                assert va == table and sec.name == name
                edge.update(vtable=va)
            elif p in (0x292,0x299,0x2b1,0x2b8):
                off = 56 if p in (0x292,0x2b1) else 72
                assert (va,name) == ptrs[off] and sec.name == name
                edge.update(method=va,table_offset=off)
            else:
                package,version,source,line,col = POSITIONS[p+3 if p>0x500 and len(b)==1386 else p]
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


def inspect(root):
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    imp = imports(target)
    inputs = json.loads((root/"inputs.json").read_bytes())
    assert inputs["archives"] == ARCHIVES and inputs["files"] == FILES
    assert inputs["allocator_sha256"] == JEM_SHA
    builds,controls = {},[]
    primary = root/"1.11.1"/"limit200"
    for version in VERSIONS:
        builds[version] = {}
        for tag in CASES:
            meta = inputs["builds"][version]["cases"][tag]
            parts,local,graph = compiler(root/version/tag,meta)
            builds[version][tag] = local
            modern = version == "1.12.2"
            limited = tag == "limit200"
            n = (1286 if limited else 1213) if modern else (1389 if limited else 1253)
            assert len(parts["ACCESS_CONTROL"]) == (1213 if modern else 1253)
            keys = [*SITES,"BLOB_CONTROL","AUTH_MIDDLE"]
            for key in keys:
                method = local["methods"][key]
                assert len(parts[key]) == n - 3*(method["family"] == SPECIALIZED),(key,len(parts[key]),n)
                names = [r["symbol"] for r in method["relocations"]]
                assert sum(RESERVE in name for name in names) == (1 if modern else 4 if limited else 2)
            assert len({local["methods"][k]["object"] for k in SITES}) == len(SITES)
            print("bytes",version,tag,"direct",n,"shared helper",n-3)
            if version == "1.11.1" and limited:
                code,methods,elf = parts,local["methods"],graph
            elif version == "1.12.1" and limited:
                for key in keys:
                    assert code[key] == parts[key]
                    assert vt.bare(methods[key]["relocations"]) == vt.bare(local["methods"][key]["relocations"])
            controls.append(dict(version=version,variant=tag,length=n,
                                 hashes={key:digest(parts[key]) for key in keys}))
    addresses = {"uint":0x144f4e0}
    for kind,(_,_,length,enc) in ROLES.items():
        addresses.update({LENGTH+"_"+kind:length,FIELDS+"_"+kind:enc})
    for key,(_,_,reserve) in SITES.items():
        assert addresses.setdefault("RESERVE_"+key.split("_")[1],reserve) == reserve
    expected = {methods[k]["symbol"]:a for k,a in addresses.items()}
    assert len(expected) == len(addresses)
    anchors,rows,packed = [],[],bytearray()
    for key,u in addresses.items():
        native = target.body(u)
        b = code[key]
        assert len(b) == len(native)
        fields = vt.bare(methods[key]["relocations"])
        chk = vt.compare(b,native,fields)
        assert chk["relocation_qualified"] and (key != "uint" or chk["raw_equal"])
        anchors.append(dict(key=key,start=u,length=len(b),source_sha256=digest(b),
                            target_sha256=digest(native),comparison=chk))
    print("Confirmed",len(anchors),"helper comparisons at",len(set(addresses.values())),"sites")
    callers = []
    for dest,pair in ((0x2987e90,(0x22f3730,0x22f94a0)),(0x59fad40,(0x5b08420,0x5b09b80))):
        for start in pair:
            body = target.body(start)
            assert len(body) == 77 and body[27:34] == b"\x48\x8d\x96\xd0\x00\x00\x00"
            assert body[37] == 0xe8 and rip(body,start,38) == dest
            callers.append(dict(start=start,callee=dest,length=len(body),target_sha256=digest(body)))
    print("Verified four EIP-4844 OnceLock caller edges without credit")
    tables = {}
    counts = {}
    for key,(u,table,_) in SITES.items():
        kind,_ = key.split("_")
        eip,ty,length,enc = ROLES[kind]
        method = methods[key]
        native,b = target.body(u),code[key]
        assert len(native) == len(b) == (1389 if kind=="AUTH" else 1386)
        assert b[393:396] == native[393:396] == bytes((0xc6,0x00,ty))
        fields = vt.bare(method["relocations"])
        assert len(fields) == 36
        assert all(b[f["offset"]:f["offset"]+4] == bytes(4) for f in fields)
        chk = vt.compare(b,native,fields)
        assert chk["relocation_qualified"] and not chk["raw_equal"]
        vt.negative_controls(b,native,fields)
        assert not vt.compare(b,target.read(target.text,u+1,len(b)),fields)["relocation_qualified"]
        all_fdes = [v for v,e in target.frames.items() if e-v==len(b)]
        counts[len(b)] = len(all_fdes)
        equal = [v for v in all_fdes if vt.compare(b,target.body(v),fields)["relocation_qualified"]]
        assert sorted(equal) == sorted(v for name,(v,_,_) in SITES.items() if name.split("_")[0] == kind)
        assert [v for v in equal if rip(target.body(v),v,0x249)==table] == [u]
        other = "BLOB_CONTROL" if kind=="AUTH" else "AUTH_MIDDLE"
        wrong = vt.compare(code[other],native,vt.bare(methods[other]["relocations"]))
        assert wrong["non_relocation_difference_offsets"] == [395]
        slots,ptrs = vtable(target,primary/method["object"],method,table)
        assert tables.setdefault(table,slots) == slots
        alternate = builds["1.12.1"]["limit200"]["methods"][key]
        path = root/"1.12.1"/"limit200"/alternate["object"]
        assert vtable(target,path,alternate,table)[0] == slots
        edges = observe(target,elf,method,u,expected,imp,table,ptrs)
        assert [edges[i]["callee"] for i in (0,3,6)] == [length,length,enc]
        assert [e["position"] for e in edges if "location" in e] == [list(x[3:]) for x in POSITIONS.values()]
        assert edges[15]["location"] == 0x63f6008 and edges[25]["location"] == edges[32]["location"]
        print(hex(u),key,chk["raw_equal_bytes"],"of",len(native),"raw,",len(fields),"unresolved fields")
        rows.append(dict(id=f"node115-tokio-alloy-imports-{u:x}",role=key,transaction=eip,method=method["family"],
                         start=u,end=target.frames[u],source_offset=len(packed),matching_sites=sorted(equal),
                         source_body_sha256=digest(b),target_body_sha256=digest(native),
                         relocations=fields,comparison=chk,observations=edges,wrong_role=wrong))
        packed.extend(b)
    assert len(tables) == 3 and len(packed) == 6939 and counts == {1389:8,1386:12}
    assert len({r['source_body_sha256'] for r in rows}) == 2
    assert sum(r["comparison"]["non_relocation_bytes"] for r in rows) == 6219
    assert sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 6296
    print("Raw agreement 6296 of",len(packed))
    print("Same-size FDEs",counts,"and 45 slots on each of three BufMut tables")
    print("Rejected 6219 literal mutations, 180 field omissions, five shifts and five wrong transaction types")
    proof = dict(target_sha256=target.sha,archives=ARCHIVES,allocator_sha256=JEM_SHA,anchors=anchors,
                 controls=controls,records=rows,tables=tables,callers=callers,fde_counts=counts,bodies_sha256=digest(packed))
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
            original = pinned(HERE/name,"564579828f508317ce2248f152b91cc33bcacb31aae4a3c57e9ea79ed02bea66")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
