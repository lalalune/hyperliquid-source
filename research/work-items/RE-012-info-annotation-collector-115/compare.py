"""RE-012 #3921. Static collector and annotation projection on node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
reader = runpy.run_path(str(HERE.parent / "RE-012-info-token-annotations-115/compare.py"))
timing, q = reader["timing"], reader["q"]
require, sha = q["require"], q["sha"]
COLLECT, PROJECT, FIND = 0x2381930, 0x2F05140, 0x294CB00
ALLOC = ("_rjem_malloc", 9, 0x64DF480)
FREE = ("_rjem_sdallocx", 9, 0x64DF4A0)
ERROR = ("12handle_error", 9, 0x64DF498)
COPY = ("memcpy", 9, 0x64DF508)
RESUME = ("_Unwind_Resume", 4, 0x63F0A50)
DROP = ("7destroy17", 4, 0x2311360)
ROWS = ("Vec$LT$$LP$u64$C$rows..Annotation", 4, 0x22FE6D0)
STRINGS = ("Vec$LT$alloc..string..String", 4, 0x2EE7FD0)
NEXT = ("8find_map17", 4, FIND)
# Full symbol extent, symbol fragment and RELA order, including cleanup.
PLAN = {
    COLLECT: (679, "spec_from_iter_nested", [
        NEXT, ALLOC, NEXT, ("21do_reserve_and_handle", 4, 0x231E050), ERROR,
        DROP, RESUME, DROP, ROWS, RESUME, ROWS, RESUME]),
    PROJECT: (339, "copy_note", [
        ALLOC, COPY, ALLOC, COPY, ("5clone17", 4, 0x2EEA710),
        ERROR, ERROR, FREE, FREE, RESUME]),
    0x2EEA710: (366, "5clone17", [ERROR, ALLOC, ALLOC, COPY, ERROR, ERROR, STRINGS, RESUME]),
    0x2EE7FD0: (124, STRINGS[0], [FREE, FREE]),
    0x22FE6D0: (99, ROWS[0], [DROP, FREE]),
    0x231E050: (142, "21do_reserve_and_handle", [ERROR, ("11finish_grow", 4, 0x231DC90), ERROR]),
    0x231DC90: (233, "11finish_grow", [
        ("_rjem_rallocx", 9, 0x64DF580), ("_rjem_realloc", 9, 0x64DF588),
        ("_rjem_mallocx", 9, 0x64DF590), ALLOC]),
}
SLOTS = {0x64DF480: 0x6355830, 0x64DF498: 0x141E264, 0x64DF4A0: 0x635DE30,
         0x64DF580: 0x635A790, 0x64DF588: 0x635A7A0, 0x64DF590: 0x63577F0,
         0x64768D8: 0x432B6F, 0x64E4DD8: PROJECT, 0x64E4EC8: 0x3C07600, 0x64DF830: 0x1680C10}


def bindings(node):
    elf = ELFFile(io.BytesIO(node.data))
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", rel.data()) if a in SLOTS}
    require(slots == {a: (8, v) for a, v in SLOTS.items()}, "relative GOT bindings")
    imports = {}
    for table, va, kind, name in [(".rela.dyn", 0x64DF508, 6, "memcpy"),
                                  (".rela.plt", 0x64EE178, 7, "_Unwind_Resume")]:
        sec = elf.get_section_by_name(table)
        link = elf.get_section(sec["sh_link"])
        sym, = [k >> 32 for a, k, v in struct.iter_unpack("<QQq", sec.data())
                if a == va and k & 0xffffffff == kind and v == 0]
        require(link.get_symbol(sym).name == name, "import")
        imports[hex(va)] = name
    stub = node.read(RESUME[2], 6, ".plt")
    require(stub[:2] == b"\xff\x25" and RESUME[2] + 6 + struct.unpack("<i", stub[2:])[0]
            == 0x64EE178, "unwind stub")
    return dict(relative={hex(a): hex(v) for a, v in SLOTS.items()}, imports=imports,
                resume=stub.hex())


def landing(sites, offset):
    return next(((pad, action) for start, length, pad, action in sites
                 if start <= offset < start + length), None)


def unwind(node, elf, sec, va):
    if va != PROJECT:
        return timing["helper_frame"](node, elf, sec, va)
    frame = timing["frame"](elf, sec)
    sites, encoded = node.sites(va)
    expected = [row.copy() for row in sites]
    require(expected[:2] == [[0, 170, 0, 0], [170, 17, 282, 0]], "projection LSDA")
    expected[:2] = [[0, 174, 0, 0], [174, 13, 282, 0]]
    require(frame["sites"] == expected and frame["cfi"] == node.cfi(va).hex() + "00000000", "projection frame")
    require(sec.data()[170:174] == bytes.fromhex("4983c430"), "add r12, 48")
    calls = {}
    for ins in node.instructions(va):
        if ins.mnemonic == "call":
            offset = ins.address - va
            action = landing(sites, offset)
            require(action == landing(expected, offset), "call landing")
            calls[hex(offset)] = action
    require(calls["0xb6"] == (282, 0) and calls["0x10d"] == (277, 0), "partial owners")
    return dict(**frame, target_cfi=node.cfi(va).hex(), target_sites=sites,
                target_site_bytes=encoded, call_actions=calls)


def place(va, raw, fields):
    body = bytearray(raw)
    for f in fields:
        offset = f["offset"]
        struct.pack_into("<i", body, offset, int(f["dest"], 16) + f["addend"] - va - offset)
    return bytes(body)


def compare(node, elf, sec, va, probe):
    size, _, plan = probe
    raw, target = sec.data(), node.code(va)
    require(len(raw) == len(target) == size, "extent")
    fields = []
    for r, (tag, kind, dest) in zip(timing["relocations"](elf, sec.name), plan, strict=True):
        offset, k, sym, addend, _ = r
        require(tag in sym and k == kind and addend == -4, "RELA symbol/type/addend")
        require(raw[offset:offset+4] == bytes(4), "placeholder")
        fields.append(dict(offset=offset, symbol=sym, kind=k, addend=addend, dest=hex(dest)))
    placed = place(va, raw, fields)
    require(placed == target, "placed " + hex(va))
    for i, f in enumerate(fields):
        bad = fields.copy()
        bad[i] = dict(f, dest=hex(int(f["dest"], 16) + 1))
        require(place(va, raw, bad) != target, "wrong edge")
    require(place(va, bytes([raw[0] ^ 1]) + raw[1:], fields) != target, "opcode control")
    count = sum(a == b for a, b in zip(raw, target))
    print(f"{va:#x} {count}/{size} raw, {len(fields)} fields, {size}/{size} placed")
    return dict(start=hex(va), end=hex(va+size), section=sec.name, fde=node.frame(va),
                raw=raw.hex(), target=target.hex(), placed=placed.hex(), fields=fields,
                raw_equal=count, placed_equal=size, raw_sha256=sha(raw), target_sha256=sha(target),
                unwind=unwind(node, elf, sec, va))


def boundaries(node):
    # Decode count and sentinel tests at their actual instruction boundaries.
    checks = []
    for va, at, operands, jump, dest, inputs, outcomes in [
        (FIND, 0x294CB9C, "r13, qword ptr [rbx + 0x28]", "jae", 0x294CC52,
         [(0, 0), (3, 4), (4, 4), (5, 4), (2**64-1, 4)], [1, 0, 1, 1, 1]),
        (COLLECT, 0x2381B25, "r13, qword ptr [rsp]", "jne", 0x2381A80,
         [(3, 4), (4, 4), (7, 8), (8, 8)], [1, 0, 1, 0]),
        (COLLECT, 0x2381AE6, "rax, rcx", "je", 0x2381B54,
         [(x, 2**63) for x in (0, 1, 2**63-1, 2**63)], [0, 0, 0, 1]),
        (0x2EEA710, 0x2EEA738, "rcx, rax", "jbe", 0x2EEA748,
         [(x, m) for m in [(2**63-1)//24] for x in (m-1, m, m+1)], [1, 1, 0]),
    ]:
        ins = {i.address: i for i in node.instructions(va)}
        cmp = ins[at]
        j = ins[at+cmp.size]
        require((cmp.mnemonic, cmp.op_str, j.mnemonic, j.operands[0].imm)
                == ("cmp", operands, jump, dest), "branch")
        raw = cmp.bytes + j.bytes
        if jump in ("je", "jbe"):
            load = ins[at-10]
            require(load.mnemonic == "movabs" and load.operands[1].imm % 2**64 == inputs[0][1],
                    "immediate")
            raw = load.bytes + raw
        taken = [{"jae": x >= y, "jne": x != y, "je": x == y, "jbe": x <= y}[jump]
                 for x, y in inputs]
        require(taken == outcomes, "branch boundary")
        checks.append(dict(compare=hex(at), destination=hex(dest), jump=jump,
                           operands=operands, raw=raw.hex(), inputs=inputs, taken=taken))
    return checks


def assets_control(node, build):
    """Place the separate assets probe. Its opaque record is not the source layout."""
    deps = build / "assets/x86_64-unknown-linux-gnu/release/deps"
    matches = []
    for path in sorted(deps.glob("hl_i3908_b17_bin-*.hl_i3908_b17_l1-*.rcgu.o.rcgu.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if "18next_extra_294cb00" in sym.name and sym["st_size"]:
                sec = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"] == 351,
                        "assets symbol")
                matches.append((elf, sec))
    (elf, sec), = matches
    require(sha(sec.data()) == "7cc0517d79bc826c85c21311120c70793487e714fd0a78377a222d0ee1cac8cb",
            "assets body before placement")
    obj_location, = [elf.get_section(sym["st_shndx"]).data()
                     for _, k, _, _, sym in timing["relocations"](elf, sec.name) if k == 2]
    location = node.read(0x64768D8, 24, ".data.rel.ro")
    require(struct.unpack("<QQII", location) == (0, 19, 119, 33) and
            node.read(0x432B6F, 19, ".rodata") == b"l1/src/spot_meta.rs" and
            obj_location != location, "different panic locations")
    probe = (351, "18next_extra_294cb00", [
        ("8class_of17", 9, 0x64E4EC8), ("10next_token17", 4, 0x2391040),
        ("5Extra4copy17", 9, 0x64E4DD8), (".data.rel.ro", 2, 0x64768D8),
        ("13unwrap_failed", 9, 0x64DF830)])
    return dict(body=compare(node, elf, sec, FIND, probe), object_location=obj_location.hex(),
                target_location=location.hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = q["Image"](q["NODE"])
    records, gaps = {}, {}
    for obj in sorted((args.build / "rows").glob("rows.rows.*.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            for va, (size, tag, _) in PLAN.items():
                if tag in sym.name:
                    require(va not in records and sym["st_value"] == 0 and
                            sym["st_size"] == sec["sh_size"] == size, "unique complete symbol")
                    records[va] = compare(node, elf, sec, va, PLAN[va])
            for tag, va in [(NEXT[0], FIND), (DROP[0], DROP[2]), ("4next17", 0x2391040)]:
                if tag in sym.name:
                    raw, target = sec.data(), node.code(va)
                    require(len(raw) != len(target), "revisit extent")
                    gaps[hex(va)] = dict(section=sec.name, source=raw.hex(), target=target.hex(),
                                         size=len(raw), target_size=len(target), fde=node.frame(va))
    require(records.keys() == PLAN.keys() and len(gaps) == 3, "incomplete build")
    refs = [i.address+i.size+i.disp for i in node.instructions(FIND) if "rip" in i.op_str]
    require(refs == [0x64E4EC8, 0x64E4DD8, 0x64768D8, 0x64DF830], "projection slot")
    result = dict(target_sha256=q["SHA"], bindings=bindings(node), unmatched=gaps,
                  boundaries=boundaries(node), assets_control=assets_control(node, args.build),
                  incoming=[reader["caller"](node, reader["READ"], COLLECT, [0x2CFA4E3]),
                            reader["caller"](node, COLLECT, FIND, [0x2381950, 0x2381AD2])],
                  records=[records[va] for va in PLAN])
    text = json.dumps(result, sort_keys=True, indent=2) + "\n"
    output = HERE / "comparison.json"
    if args.write:
        output.write_text(text, encoding="utf-8")
    require(output.read_text(encoding="utf-8") == text, "record changed")
    print(q["SHA"], "verified", len(records), "placed plus separate assets control,", len(gaps), "extent mismatches")


if __name__ == "__main__":
    main()
