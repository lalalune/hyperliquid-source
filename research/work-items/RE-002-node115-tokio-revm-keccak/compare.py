"""Verify the three REVM KECCAK256 wrappers and keccak-asm source witnesses on Linux #115."""
from pathlib import Path
from elftools.elf.elffile import ELFFile
import argparse
import importlib.util
import io
import json
import struct

from build import ARCHIVES, CASES, FILES, HERE, PARTS, VERSIONS, digest, pinned

ITEMS = Path("research/work-items")
reader = ITEMS/"RE-002-node115-tokio-revm-control-raw/compare.py"
pinned(reader,"2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("control",reader)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
OP = 0x20
EXPECTED = [(0,2,0x29982d0,850,790,599),(2,4,0x43346f0,842,783,598),(4,5,0x4f061f0,842,783,598)]
NATIVE = {"KECCAK_ASM_SHA3_absorb":(0x64df7c8,0x633a380,224),
          "KECCAK_ASM_SHA3_squeeze":(0x64df7d0,0x633a460,114)}
STATE = "keccak-asm/src/state.rs"


def prior_checks(target,prior):
    path = prior/"RE-001-i11387-r6w13-crate-version-join/measurements.json"
    db = json.loads(pinned(path,"765b92d50972f5958aef8b5cf0f7787ddccfc71f581e81b6e8bdaa730d4fcf74"))
    row, = [r for r in db["rows"] if r["crate"] == "keccak-asm"]
    assert db["target_sha256"] == target.sha and row["full_source_release_identity"] == "unresolved"
    assert row["version_status"] == "missing" and row["build_candidates"] == []
    point = row["location_example"]
    assert point == dict(column=40,line=113,descriptor_va="0x63f6008",path_va="0x43fdc1",file="src/state.rs")
    assert target.rel[0x63f6008] == 0x43fdc1
    for v in VERSIONS:
        path = prior/"RE-002-node115-keccak-version-compare"/f"sha3-asm-{v}-linked-text.bin"
        text = pinned(path,"67a848a6862bf18c57ae3f6297156b3f6d6a2f5668a05130deafe1804c39b875")
        assert target.read(target.text,0x633a000,1613) == text
        for slot,u,n in NATIVE.values():
            off = u-0x633a000
            assert target.rel[slot] == u and text[off:off+n] == target.body(u)
    print("Checked the #11387 descriptor and both 1613-byte native comparisons")
    return point


def classify(name):
    if "revm_interpreter12instructions6system9keccak25617h" in name:
        return "keccak256"


def probe(folder,meta):
    paths = sorted(folder.glob("*.o"))
    assert {p.name:digest(p.read_bytes()) for p in paths} == meta["objects"]
    table = folder/"table.merged"
    slots,_,markers = control.compiler(table,"41.0.0")
    (method,code), = vt.objects(paths,classify)
    assert slots[OP] == (method["section"],code)
    assert [i for i,x in slots.items() if x == slots[OP]] == [OP]
    assert method["section"] == ".text."+method["symbol"]
    method.update(body_sha256=digest(code),length=len(code))
    image = table.read_bytes()
    elf = ELFFile(io.BytesIO(image))
    layout = struct.unpack("<10Q",elf.get_section_by_name(".rodata.LAYOUT").data())
    assert layout[3]+layout[6] == 0x250 and layout[8] == 0x270
    return slots,dict(layout=layout,markers=markers,method=method,merged_sha256=digest(image)),elf


def imports(target):
    elf = ELFFile(io.BytesIO(target.raw))
    sym = elf.get_section_by_name(".dynsym")
    external = {}
    for name in (".rela.dyn",".rela.plt"):
        for r in elf.get_section_by_name(name).iter_relocations():
            if r["r_info_type"] in (6,7):
                external[r["r_offset"]] = sym.get_symbol(r["r_info_sym"]).name
    return elf.get_section_by_name(".plt"),external


def location(target,elf,symbol,observed):
    assert symbol["st_value"] == 0
    section = elf.get_section(symbol["st_shndx"])
    assert section["sh_size"] == 24 and section.name.startswith(".data.rel.ro.")
    n,line,col = struct.unpack("<QII",section.data()[8:])
    rela = elf.get_section_by_name(".rela"+section.name)
    rel, = rela.iter_relocations()
    assert rel["r_offset"] == 0 and rel["r_info_type"] == 1
    string = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
    data = elf.get_section(string["st_shndx"]).data()
    offset = string["st_value"]+rel["r_addend"]
    assert 0 <= offset < offset+n <= len(data)
    source = data[offset:offset+n]
    size,x,y = struct.unpack("<QII",target.read(target.dr,observed+8,16))
    path = target.read(target.ro,target.rel[observed],size).split(b"z_vendor/",1)[1].decode()
    assert (line,col) == (x,y)
    name,file = path.split("/",1)
    assert name in ("keccak-asm","revm-interpreter")
    version = "0.1.8" if name == "keccak-asm" else "41.0.0"
    assert source.endswith(f"{name}-{version}/{file}".encode())
    if path == STATE:
        assert (observed,x,y) == (0x63f6008,113,40)
    return dict(path=path,position=[x,y],record=observed)


def observe(target,elf,method,start,imp):
    plt,external = imp
    native = target.body(start)
    rela = elf.get_section_by_name(".rela"+method["section"])
    symbols = elf.get_section(rela["sh_link"])
    results = []
    for field,rel in zip(method["relocations"],rela.iter_relocations(),strict=True):
        p,kind,name = field["offset"],field["kind"],field["symbol"]
        assert (p,kind,-4) == (rel["r_offset"],rel["r_info_type"],rel["r_addend"])
        assert field["width"] == 4 and field["addend"] == -4
        symbol = symbols.get_symbol(rel["r_info_sym"])
        va = control.field(native,start,p)
        edge = dict(offset=p)
        if kind == 2:
            assert native[p-2] == 0x8d
            edge.update(location(target,elf,symbol,va))
        elif kind == 4:
            assert name == "_Unwind_Resume" and native[p-1] == 0xe8
            stub = target.read(plt,va,6)
            slot = control.field(stub,va,2)
            assert stub[:2] == b"\xff\x25" and external[slot] == name
            edge.update(plt=va,slot=slot,imported=name)
        else:
            assert kind == 9 and native[p-2:p] == b"\xff\x15"
            edge["slot"] = va
            if name in ("memcpy","memset"):
                assert external[va] == name
                edge["imported"] = name
            else:
                u = target.rel[va]
                body = target.body(u)
                if name in NATIVE:
                    assert NATIVE[name] == (va,u,len(body))
                    edge["assembly"] = name
                elif "resize_memory_cold" in name:
                    assert u == 0x45244c0 and symbol.name == name
                    helper = elf.get_section(symbol["st_shndx"])
                    assert symbol["st_value"] == 0 and symbol["st_size"] == len(body) == helper["sh_size"]
                    fields = [dict(offset=r["r_offset"],kind=r["r_info_type"],width=4,addend=r["r_addend"])
                              for r in elf.get_section_by_name(".rela"+helper.name).iter_relocations()]
                    check = vt.compare(helper.data(),body,fields)
                    assert check["relocation_qualified"]
                    edge.update(compiler_sha256=digest(helper.data()),fields=fields,comparison=check)
                elif "panic_const_sub_overflow" in name:
                    assert u == 0x1681e40
                else:
                    assert "panic_const_add_overflow" in name and u == 0x1681da0
                edge.update(callee=u,target_length=len(body),target_sha256=digest(body))
        results.append(edge)
    assert len(results) == 15
    assert [r["path"] for r in results if "path" in r] == [
        STATE,"revm-interpreter/src/interpreter_types.rs",*["revm-interpreter/src/interpreter/shared_memory.rs"]*2]
    assert [r["assembly"] for r in results if "assembly" in r] == [
        "KECCAK_ASM_SHA3_absorb","KECCAK_ASM_SHA3_absorb","KECCAK_ASM_SHA3_squeeze"]
    return results


def inspect(root,prior):
    inputs = json.loads((root/"inputs.json").read_bytes())
    assert inputs["files"] == FILES and inputs["archives"] == ARCHIVES
    sources = inputs["sources"]
    assert set(sources) == {f"0.1.{i}" for i in range(5,10)}
    assert all(sources[f"0.1.{i}"] == sources["0.1.8"] for i in range(5,8))
    assert sources["0.1.8"]["position"] == [113,40] and sources["0.1.9"]["position"] == [119,40]
    assert all(set(d["hashes"]) == set(PARTS) for d in sources.values())
    assert sources["0.1.8"]["hashes"]["state.rs"] != sources["0.1.9"]["hashes"]["state.rs"]
    print("Source text agrees across 0.1.5 through 0.1.8 for",", ".join(PARTS))
    builds,variants,objects = {},{},{}
    for v in VERSIONS:
        builds[v],variants[v],objects[v] = {},{},{}
        for tag in CASES:
            meta = inputs["builds"][v]["cases"][tag]
            variants[v][tag],builds[v][tag],objects[v][tag] = probe(root/v/tag,meta)
        assert len({m["method"]["symbol"] for m in builds[v].values()}) == 3
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    previous = prior_checks(target,prior)
    imp = imports(target)
    tables = []
    for a in control.locate(target,variants["0.1.8"]["boxed"]):
        refs,markers = control.trace(target,a)
        assert all(markers == row["markers"] for v in VERSIONS for row in builds[v].values())
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        assert sites.count(sites[OP]) == 1
        tables.append(dict(base=a,slots={OP:sites[OP]},metadata=refs,locations=markers))
    assert [t["base"] for t in tables] == [0x6441210,0x6441f00,0x6485ef8,0x6486c60,0x649eea0]
    print("Five 256-entry tables, 64 anchor bodies, four source positions each")
    packed,rows,controls = bytearray(),[],[]
    for tag,(lo,hi,u,n,raw,short) in zip(CASES,EXPECTED,strict=True):
        selected = [t for t in tables if t["slots"][OP] == u]
        assert selected == tables[lo:hi]
        bases = [t["base"] for t in selected]
        native = target.body(u)
        code = variants["0.1.8"][tag][OP][1]
        method = builds["0.1.8"][tag]["method"]
        fields = vt.bare(method["relocations"])
        assert len(code) == len(native) == n and len(fields) == 15
        assert all(code[f["offset"]:f["offset"]+4] == bytes(4) for f in fields)
        check = vt.compare(code,native,fields)
        assert check["relocation_qualified"] and check["raw_equal_bytes"] == raw
        vt.negative_controls(code,native,fields)
        assert not vt.compare(code,target.read(target.text,u+1,n),fields)["relocation_qualified"]
        for a in bases:
            for i in range(256):
                if i == OP:
                    continue
                other = target.body(target.rel[a+8*i])
                assert n != len(other) or not vt.compare(code,other,fields)["relocation_qualified"]
        obs = observe(target,objects["0.1.8"][tag],method,u,imp)
        alt = variants["0.1.9"][tag][OP][1]
        assert len(alt) == short < n
        names = [f["symbol"] for f in builds["0.1.9"][tag]["method"]["relocations"]]
        assert not any(s in NATIVE for s in names)
        assert sum("keccak_asm7backend12digest_const" in s for s in names) == 3
        assert sum("keccak_asm7backend10digest_dyn" in s for s in names) == 1
        controls.append(dict(version="0.1.9",variant=tag,start=u,length=short,source_sha256=digest(alt),
                             digest_const=3,digest_dyn=1,direct_assembly=0))
        print(hex(u),tag,raw,"of",n,"raw,",n-60,"literals, 15 fields unresolved. Control length",short)
        rows.append(dict(id=f"node115-tokio-revm-keccak-{u:x}",opcode=OP,role="keccak256",variant=tag,
                         tables=bases,start=u,end=target.frames[u],source_offset=len(packed),
                         source_body_sha256=digest(code),target_body_sha256=digest(native),
                         relocations=fields,comparison=check,observations=obs))
        packed.extend(code)
    assert len(packed) == 2534 and sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 2356
    print("Rejected 2354 literal mutations, 45 field omissions, three shifts and 1275 wrong table roles")
    proof = dict(target_sha256=target.sha,archives=ARCHIVES,sources=sources,prior_descriptor=previous,
                 tables=tables,records=rows,controls=controls,bodies_sha256=digest(packed))
    return {"bodies.bin":bytes(packed),"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--prior-dir",type=Path,default=ITEMS)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir,args.prior_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = pinned(HERE/name,"e6e858f5b49d56545abc4e3b6ad8305bef6b73e18152e6777e43c2566732fbf5")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
