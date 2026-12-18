"""REVM copies, stores and SLOAD compiler comparisons for Linux x86-64 #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from build import CASES, HERE, host

CONTROL, pinned = host.CONTROL, host.pinned

if not __debug__:
    raise RuntimeError("Run without -O")

path = CONTROL/"compare.py"
pinned(path, "2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("revm_control", path)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
SLOAD = 0x54
ROLES = {0x37:"calldatacopy", 0x39:"codecopy", 0x3e:"returndatacopy",
         0x52:"mstore", 0x53:"mstore8", 0x5e:"mcopy", SLOAD:"sload"}
EXPECTED = [0x29977e0, 0x2997fb0, 0x2997bd0, 0x29975b0, 0x29976e0, 0x29971e0,
            0x4330ea0, 0x4f04140]
COUNTS = [12,13,11,5,5,10,4,4]


def classify(name):
    for i, role in ROLES.items():
        mod = "4host" if i == SLOAD else ("6memory" if i >= 0x50 else "6system")
        if f"revm_interpreter12instructions{mod}{len(role)}{role}17h" in name:
            return role


def probe(folder, tag, meta):
    paths = sorted(folder.glob("*.o"))
    assert meta["variant"] == list(CASES[tag])
    assert {p.name:vt.digest(p.read_bytes()) for p in paths} == meta["objects"]
    merged = (folder/"table.merged").read_bytes()
    elf = ELFFile(io.BytesIO(merged))
    assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
    secs = dict(enumerate(elf.iter_sections()))
    layout = struct.unpack("<10Q", elf.get_section_by_name(".rodata.LAYOUT").data())
    assert (layout[6]+layout[3], layout[6]+layout[9], layout[8]) == (0x250, 0x258, 0x270)
    table = elf.get_section_by_name(".rela.data.rel.ro.TABLE")
    assert table.num_relocations() == 256 and secs[table["sh_info"]]["sh_size"] == 2048
    sym = secs[table["sh_link"]]
    slots = {}
    for i,rel in enumerate(table.iter_relocations()):
        assert rel["r_offset"] == i*8 and rel["r_info_type"] == 1
        k = sym.get_symbol(rel["r_info_sym"])
        section = secs[k["st_shndx"]]
        assert section.name.startswith(".text.") and k["st_value"]+rel["r_addend"] == 0
        slots[i] = section.name, section.data()
    methods = {}
    found = vt.objects(paths, classify)
    assert len(found) == len(ROLES)
    for i, role in ROLES.items():
        (m,code), = [(m,b) for m,b in found if m["family"] == role]
        assert slots[i] == (m["section"],code) and m["section"] == ".text."+m["symbol"]
        assert [j for j,(name,_) in slots.items() if name == m["section"]] == [i]
        merged_rela = elf.get_section_by_name(".rela"+m["section"])
        assert all(f["addend"] == -4 and f["width"] == 4 for f in m["relocations"])
        assert [(r["r_offset"],r["r_info_type"]) for r in merged_rela.iter_relocations()] == [
            (f["offset"],f["kind"]) for f in m["relocations"]]
        m["body_sha256"] = vt.digest(code)
        methods[i] = m
    return slots, dict(layout=layout, methods=methods, merged_sha256=vt.digest(merged)), (elf, secs, sym)


def imports(target):
    image = ELFFile(io.BytesIO(target.raw))
    sym = image.get_section_by_name(".dynsym")
    records = {}
    for name in (".rela.dyn", ".rela.plt"):
        for rel in image.get_section_by_name(name).iter_relocations():
            if rel["r_info_type"] in (6,7):
                records[rel["r_offset"]] = sym.get_symbol(rel["r_info_sym"]).name
    return image.get_section_by_name(".plt"), records


def location(target, data, field, resolved, slots):
    elf, secs, sym = data
    section, offset = resolved
    assert offset == -4
    if section.name.startswith(".rodata"):
        literal = section.data()
        assert literal == b"dest is out of bounds" and target.read(target.ro, slots, len(literal)) == literal
        return dict(literal=literal.decode(), address=slots)
    assert section.name.startswith(".data.rel.ro.") and section["sh_size"] == 24
    n,x,y = struct.unpack("<QII",section.data()[8:])
    rel, = elf.get_section_by_name(".rela"+section.name).iter_relocations()
    assert rel["r_offset"] == 0 and rel["r_info_type"] == 1
    s = sym.get_symbol(rel["r_info_sym"])
    start = s["st_value"]+rel["r_addend"]
    text = secs[s["st_shndx"]].data()
    assert 0 <= start < start+n <= len(text)
    source = text[start:start+n]
    size,line,col = struct.unpack("<QII",target.read(target.dr,slots+8,16))
    observed = target.read(target.ro, target.rel[slots], size)
    assert (x,y) == (line,col) and field["kind"] == 2
    if source.startswith(b"/rustc/"):
        assert source == observed and source.endswith(b"/library/core/src/slice/index.rs")
        suffix = source
    else:
        suffix = observed.split(b"z_vendor/",1)[1]
        name,path = suffix.split(b"/",1)
        assert name in (b"revm-interpreter", b"revm-bytecode")
        assert source.endswith(b"/"+name+b"-41.0.0/"+path)
    return dict(path=suffix.decode(), position=[x,y], record=slots)


def observed(target, data, imp, item, start):
    elf, secs, sym = data
    plt, external = imp
    code = target.body(start)
    result = []
    relocation = elf.get_section_by_name(".rela"+item["section"])
    for field, record in zip(item["relocations"], relocation.iter_relocations(), strict=True):
        p, kind, name = field["offset"], field["kind"], field["symbol"]
        assert record["r_offset"] == p and record["r_info_type"] == kind
        symbol = sym.get_symbol(record["r_info_sym"])
        va = control.field(code, start, p)
        edge = dict(offset=p)
        if kind == 2:
            resolved = secs[symbol["st_shndx"]], symbol["st_value"]+record["r_addend"]
            edge.update(location(target,data,field,resolved,va))
        elif kind == 4 and name == "_Unwind_Resume":
            stub = target.read(plt,va,6)
            assert stub[:2] == b"\xff\x25"
            slot = control.field(stub,va,2)
            assert external[slot] == name
            edge.update(plt=va, slot=slot, imported=name)
        elif kind == 9 and name in ("memcpy","memmove","memset"):
            assert external[va] == name
            edge.update(slot=va, imported=name)
        else:
            assert kind in (4,9)
            addr = va if kind == 4 else target.rel[va]
            body = target.body(addr)
            edge.update(callee=addr, target_length=len(body), target_sha256=vt.digest(body))
            if kind == 9:
                edge["slot"] = va
            if "resize_memory_cold" in name or "set_data_from_global" in name or "7get_mut" in name or "sload_concrete_error" in name:
                method = secs[symbol["st_shndx"]]
                local = method.data()
                assert symbol["st_size"] == len(local) and symbol["st_value"] == 0
                edge.update(compiler_length=len(local), compiler_sha256=vt.digest(local))
                if len(local) == len(body):
                    fields = [dict(kind=r["r_info_type"], offset=r["r_offset"], width=4, addend=r["r_addend"])
                              for r in elf.get_section_by_name(".rela"+method.name).iter_relocations()]
                    check = vt.compare(local,body,fields)
                    assert check["relocation_qualified"] and not check["raw_equal"]
                    edge.update(comparison=check, helper_fields=fields)
        result.append(edge)
    return result


def inspect(root):
    local = dict(inputs=json.loads((root/"inputs.json").read_bytes()), builds={})
    variants, data = {}, {}
    for tag in CASES:
        variants[tag], local["builds"][tag], data[tag] = probe(root/tag, tag, local["inputs"][tag])
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    imp = imports(target)
    tables = []
    for a in control.locate(target, variants["single"]):
        refs,tags = control.trace(target, a)
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        slots = {i:sites[i] for i in (*ROLES,0x32,0x3a,0x46)}
        assert all(sites.count(u) == 1 for u in slots.values())
        for i in (0x32,0x3a,0x46):
            assert all(v[i][1] == target.body(sites[i]) for v in variants.values())
        tables.append(dict(base=a, slots=slots, metadata=refs, locations=tags))
    print("Five complete tables, 64 anchors, four source positions and three host opcodes each")
    rows, packed, controls, symbols = [], bytearray(), [], set()
    for index,(i,tag,t) in enumerate([(i,"single",0) for i in ROLES if i != SLOAD] +
                                     [(SLOAD,"owned",2),(SLOAD,"borrowed",4)]):
        start = tables[t]["slots"][i]
        assert start == EXPECTED[index]
        native = target.body(start)
        selected = [row["base"] for row in tables if row["slots"][i] == start]
        assert selected == [row["base"] for row in tables[t:t+(1 if t == 4 else 2)]]
        method = local["builds"][tag]["methods"][i]
        fields = vt.bare(method["relocations"])
        code = variants[tag][i][1]
        assert method["symbol"] not in symbols
        symbols.add(method["symbol"])
        assert len(fields) == COUNTS[index]
        check = vt.compare(code,native,fields)
        assert check["relocation_qualified"] and not check["raw_equal"]
        assert check["raw_equal_bytes"] == len(code)-4*len(fields)
        alt = "cache" if i == SLOAD else "owned"
        alt_code = variants[alt][i][1]
        control_row = dict(start=start, variant=alt, length=len(alt_code),
                           source_sha256=vt.digest(alt_code), target_length=len(native))
        if i != SLOAD:
            assert len(alt_code) != len(native)
        else:
            assert variants["owned"][i][1] == variants["borrowed"][i][1]
            alt_method = local["builds"][alt]["methods"][i]
            miss = vt.compare(alt_code,native,vt.bare(alt_method["relocations"]))
            assert not miss["relocation_qualified"]
            control_row["comparison"] = miss
        controls.append(control_row)
        assert not vt.compare(code,target.read(target.text,start+1,len(code)),fields)["relocation_qualified"]
        assert all(len(native) != len(variants[tag][j][1]) for j in ROLES if j != i)
        vt.negative_controls(code,native,fields)
        obs = observed(target,data[tag],imp,method,start)
        item = dict(id=f"node115-tokio-revm-storage-copy-{start:x}", opcode=i, role=ROLES[i], variant=tag,
                    tables=selected, start=start, end=target.frames[start], source_offset=len(packed),
                    source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                    relocations=fields, comparison=check, observations=obs)
        rows.append(item)
        packed.extend(code)
        print(hex(start), ROLES[i], tag, check["raw_equal_bytes"], "of", len(code), len(fields), "fields")
    edges = [e for row in rows for e in row["observations"]]
    assert len(edges) == 64 and sum("position" in e for e in edges) == 23 and sum("literal" in e for e in edges) == 1
    assert len(symbols) == 8 and len(packed) == 4102 and sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 3846
    print("Rejected 3846 literal mutations, 64 field omissions, 48 wrong roles and eight shifts")
    print("Eight unplaced functions, 23 source references and one data literal. No callee credit")
    proof = dict(target_sha256=target.sha, archive_sha256=host.SHA, tables=tables, records=rows,
                 controls=controls, bodies_sha256=vt.digest(packed))
    return {"bodies.bin":bytes(packed), "records.json":proof, "local.json":local}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir).items():
        if not isinstance(content, bytes):
            content = (json.dumps(content, sort_keys=True, separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = pinned(HERE/name, "15b5ffd1be06de29fbb241fdc25ba04861764145d0c7c597d014e2cd8b291884")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name, vt.digest(content))


if __name__ == "__main__":
    main()
