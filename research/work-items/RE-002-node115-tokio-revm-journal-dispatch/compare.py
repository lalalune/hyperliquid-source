"""REVM TLOAD and SELFDESTRUCT compiler comparisons for Linux x86-64 #115."""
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
TLOAD, SELFDESTRUCT = 0x5c, 0xff
ROLES = {TLOAD:"tload", SELFDESTRUCT:"selfdestruct"}
POSITIONS = [("gas_params.rs",405,9), ("gas_params.rs",424,13), ("gas.rs",167,9)]
FIELD_SPECS = {
    TLOAD: [(94,4)],
    SELFDESTRUCT: [(184,4),(529,2),(535,9),(542,2),(548,9),(555,2),(561,9)],
}
LAYOUT = {
    "three": (0x270, 0x265), "eip": (0x270, 0x265), "two": (0x268, 0x264),
    "four": (0x270, 0x266), "limit": (0x270, 0x26a),
}


def classify(name):
    for role in ROLES.values():
        if f"revm_interpreter12instructions4host{len(role)}{role}17h" in name:
            return role


def compiler_locations(obj, fields):
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    sections = dict(enumerate(elf.iter_sections()))
    found = []
    for field, (file,line,col) in zip(fields[1::2], POSITIONS, strict=True):
        section = elf.get_section_by_name(field["symbol"])
        assert section.name.startswith(".data.rel.ro.") and section["sh_size"] == 24
        n,x,y = struct.unpack("<QII", section.data()[8:])
        loc = elf.get_section_by_name(".rela"+section.name)
        item, = loc.iter_relocations()
        assert item["r_offset"] == 0 and item["r_info_type"] == 1
        sym = sections[loc["sh_link"]].get_symbol(item["r_info_sym"])
        start = sym["st_value"] + item["r_addend"]
        data = sections[sym["st_shndx"]].data()
        assert 0 <= start < start+n <= len(data) and (x,y) == (line,col)
        src = data[start:start+n].rstrip(b"\0")
        assert src.endswith(f"/revm-context-interface-41.0.0/src/cfg/{file}".encode())
        found.append((file,x,y))
    return found


def probe(folder, tag, meta):
    paths = sorted(folder.glob("*.o"))
    assert meta["features"] == CASES[tag]
    assert {p.name:vt.digest(p.read_bytes()) for p in paths} == meta["objects"]
    merged = (folder/"table.merged").read_bytes()
    elf = ELFFile(io.BytesIO(merged))
    assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
    secs = dict(enumerate(elf.iter_sections()))
    layout = struct.unpack("<10Q", elf.get_section_by_name(".rodata.LAYOUT").data())
    eip, = struct.unpack("<Q", elf.get_section_by_name(".rodata.EIP_OFFSET").data())
    cfg, journal = layout[6], layout[8]
    assert (cfg, cfg+layout[3], cfg+layout[9]) == (0x200, 0x250, 0x258)
    assert journal == cfg+layout[2] and (journal,cfg+eip) == LAYOUT[tag]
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
    assert len(found) == 2
    for i, role in ROLES.items():
        (m,code), = [(m,b) for m,b in found if m["family"] == role]
        assert slots[i] == (m["section"],code) and m["section"] == ".text."+m["symbol"]
        assert [j for j,(name,_) in slots.items() if name == m["section"]] == [i]
        rel = m["relocations"]
        assert [(f["offset"], f["kind"]) for f in rel] == FIELD_SPECS[i]
        assert all(f["addend"] == -4 and f["width"] == 4 for f in rel)
        assert struct.unpack_from("<I",code,76 if i == TLOAD else 135)[0] == journal
        if i == SELFDESTRUCT:
            assert struct.unpack_from("<I",code,316)[0] == cfg+eip
            assert all("panic_const_add_overflow" in f["symbol"] for f in rel[2::2])
            m["locations"] = compiler_locations(folder/m["object"], rel)
        helper = rel[0]["symbol"]
        assert "journaled_state..JournalTr" in helper and f"{len(role)}{role}17h" in helper
        callee, = sym.get_symbol_by_name(helper)
        data = secs[callee["st_shndx"]].data()
        assert callee["st_size"] == len(data)
        m.update(body_sha256=vt.digest(code), helper_length=len(data), helper_sha256=vt.digest(data))
        methods[i] = m
    return slots, dict(layout=layout, eip_offset=eip, methods=methods, merged_sha256=vt.digest(merged))


def observed(target, start, i, method):
    native = target.body(start)
    fields = method["relocations"]
    p = fields[0]["offset"]
    assert native[p-1] == 0xe8
    addr = control.field(native, start, p)
    code = target.body(addr)
    assert (addr, len(code), method["helper_length"]) == (
        (0x545e800, 518, 636) if i == TLOAD else (0x545e1a0, 1624, 2259))
    obs = dict(callee=addr, target_length=len(code), target_sha256=vt.digest(code),
               compiler_length=method["helper_length"])
    if i == SELFDESTRUCT:
        locations = []
        for loc, call, position in zip(fields[1::2], fields[2::2], method["locations"], strict=True):
            p, q = loc["offset"], call["offset"]
            assert native[p-3:p] == b"\x48\x8d\x3d" and native[q-2:q] == b"\xff\x15"
            record = control.field(native, start, p)
            n,x,y = struct.unpack("<QII",target.read(target.dr,record+8,16))
            path = target.read(target.ro, target.rel[record], n)
            file, line, col = position
            assert (x,y) == (line,col) and path.endswith(f"z_vendor/revm-context-interface/src/cfg/{file}".encode())
            slot = control.field(native, start, q)
            assert slot == 0x64df520 and target.rel[slot] == 0x1681da0 and target.rel[slot] in target.frames
            locations.append(dict(record=record, position=position, panic_slot=slot, panic_callee=target.rel[slot]))
        obs["locations"] = locations
    return obs


def inspect(root):
    local = dict(inputs=json.loads((root/"inputs.json").read_bytes()), builds={})
    variants = {}
    for tag in CASES:
        variants[tag], local["builds"][tag] = probe(root/tag, tag, local["inputs"][tag])
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    primary = variants["three"]
    tables = []
    for a in control.locate(target, primary):
        refs, tags = control.trace(target, a)
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        slots = {i:sites[i] for i in (*ROLES,0x32,0x3a,0x46)}
        assert all(sites.count(u) == 1 for u in slots.values())
        for i in (0x32,0x3a,0x46):
            assert all(v[i][1] == target.body(sites[i]) for v in variants.values())
        tables.append(dict(base=a, slots=slots, metadata=refs, locations=tags))
    print("Five 256-entry tables, 64 anchors each, four source positions and three complete host opcodes")
    rows, packed, controls = [], bytearray(), {}
    for i, role in ROLES.items():
        start = tables[-1]["slots"][i]
        assert start == (0x4f04370 if i == TLOAD else 0x4f02a00)
        assert not any(t["slots"][i] == start for t in tables[:-1])
        native = target.body(start)
        controls[i] = {}
        for tag, slots in variants.items():
            fields = vt.bare(local["builds"][tag]["methods"][i]["relocations"])
            code = slots[i][1]
            check = vt.compare(code, native, fields)
            expected = []
            if tag == "two":
                expected = [76] if i == TLOAD else [135,316]
            elif tag in ("limit", "four") and i == SELFDESTRUCT:
                expected = [316]
            assert check["non_relocation_difference_offsets"] == expected, (tag,i,check)
            assert check["relocation_qualified"] == (not expected)
            controls[i][tag] = dict(features=CASES[tag], layout=LAYOUT[tag], source_sha256=vt.digest(code), comparison=check)
            print(role, tag, "journal & EIP-8037", *map(hex,LAYOUT[tag]), "literal misses", expected)
        method = local["builds"]["three"]["methods"][i]
        fields = vt.bare(method["relocations"])
        code = primary[i][1]
        assert code == variants["eip"][i][1] and primary[i][0] != variants["eip"][i][0]
        check = controls[i]["three"]["comparison"]
        assert check["raw_equal_bytes"] == len(code)-4*len(fields)+1 and not check["raw_equal"]
        assert not vt.compare(code, target.read(target.text, start+1, len(code)), fields)["relocation_qualified"]
        assert all(len(code) != len(target.body(t["slots"][i])) for t in tables[:-1])
        assert all(len(code) != len(primary[j][1]) for j in ROLES if j != i)
        vt.negative_controls(code, native, fields)
        item = dict(id=f"node115-tokio-revm-journal-dispatch-{start:x}", role=role, opcode=i,
                    start=start, end=target.frames[start], tables=[tables[-1]["base"]], variant="three",
                    source_body_sha256=vt.digest(code), target_body_sha256=vt.digest(native),
                    source_offset=len(packed), relocations=fields, comparison=check,
                    observation=observed(target,start,i,method))
        rows.append(item)
        packed.extend(code)
        print(hex(start), role, check["raw_equal_bytes"], "of", len(code), len(fields), "fields")
    assert len(packed) == 708 and sum(r["comparison"]["raw_equal_bytes"] for r in rows) == 678
    print("Rejected 676 literal mutations, eight field omissions, two wrong roles and two shifted windows")
    print("Two unplaced functions. Both journal helpers differ in size. No helper or feature identity credit")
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
            original = pinned(HERE/name, "bcf28df6022a0d3962aaed021f02be220aeb97a33e5408c8fef40fd27e240ba7")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name, vt.digest(content))


if __name__ == "__main__":
    main()
