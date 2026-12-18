"""RE-001 #3914, compare the pending insertion called by the #115 approval write."""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-agent-approve-3be8990"
spec = importlib.util.spec_from_file_location("primary", BASE / "census.py")
primary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(primary)
from byte_progress import compare, digest, require

Image, dest = primary.Image, primary.dest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3eca790, 0x3ecac0b
SIZE = END - START
CALLS = {0x25b: 0x43bd880, 0x28f: 0x43bd700, 0x43f: 0x392ffe0,
         0x454: 0x392ffe0, 0x469: 0x392ffe0, 0x471: 0x63f0a50}
GOT = {0x2db: 0x64e63c8, 0x39a: 0x64e63d0, 0x3b5: 0x64df620, 0x3dc: 0x64df620,
       0x3f3: 0x64df520, 0x402: 0x64df848, 0x423: 0x64df520, 0x432: 0x64df848,
       0x447: 0x64df4c0, 0x45c: 0x64df4c0, 0x477: 0x64df4c0}
SLOTS = {0x64e63c8: 0x43bbe90, 0x64e63d0: 0x3ee2470, 0x64df620: 0x1680cbf,
         0x64df520: 0x1681da0, 0x64df848: 0x1681e40, 0x64df4c0: 0x1680cab}
NAMES = {0x43bd880: "17try_reserve_exact", 0x43bd700: "13reserve_exact", 0x392ffe0: "4drop17",
         0x43bbe90: "8grow_one", 0x3ee2470: "14reserve_rehash", 0x1680cbf: "18panic_bounds_check",
         0x1681da0: "24panic_const_add_overflow", 0x1681e40: "24panic_const_sub_overflow",
         0x1680cab: "16panic_in_cleanup", 0x63f0a50: "_Unwind_Resume"}
# Location VA, target line, compiled line, column. IndexMap has three hits.
IM = "indexmap/src/map/core.rs"
HB = "hashbrown-0.15.2/src/raw/mod.rs"
DATA = {
    0x5c: (0x647aaa8, HB, 1677, 1677, 29), 0x3a9: (0x647a850, IM, 59, 59, 35),
    0x3be: (0x647a958, HB, 89, 89, 9), 0x3c7: (0x647a940, HB, 88, 88, 9),
    0x3d0: (0x647a8c8, IM, 344, 344, 56), 0x3e5: (0x647aa90, HB, 1606, 1606, 18),
    0x3fc: (0x647aa60, HB, 2312, 2312, 9), 0x40b: (0x647aa00, HB, 2444, 2444, 22),
    0x414: (0x647aa78, HB, 2314, 2314, 9), 0x41d: (0x647a838, HB, 1252, 1252, 9),
    0x42c: (0x647a880, IM, 527, 527, 19),
}
SITES = CALLS | GOT | {k: v[0] for k, v in DATA.items()}


def location(img, ptr, file, line, column, target):
    length, ln, col = struct.unpack("<QII", img.read(ptr + 8, 16))
    require(length < 512 and (ln, col) == (line, column), "line or column")
    name = img.read(img.relative[ptr], length)
    suffix = "/z_vendor/" + file if target else "/vendor/" + file.replace("indexmap/", "indexmap-2.10.0/")
    require(name.endswith(suffix.encode()), "file")
    return dict(suffix=suffix, line=ln, column=col, length=length, pointer=hex(img.relative[ptr]))


def unwind(img, start):
    f = img.extent(start, SIZE)
    lsda = img.read(f["lsda"], 56)
    require(lsda[:5] == bytes.fromhex("ff9b350130"), "LSDA")
    f["lsda_hex"] = lsda.hex()
    f["personality_slot"] = dest(bytes.fromhex(f["cie_hex"]), f["cie"], 19) - 4
    f["personality"] = img.relative[f["personality_slot"]]
    return f


def inspect(node, caller, path):
    image = Image(path)
    symbols = image.elf.get_section_by_name(".symtab")
    parent, frame, fields = primary.rebuild(path)
    primary.check_unwind(caller[1]["fde"], frame)
    result = compare(parent, caller[0], fields)
    require(result["relocation_qualified"], "approval body")
    call, = [f for f in fields if f["offset"] == 0x3be]
    require(int(call["target_va"], 16) == START and call["symbol_size"] == SIZE, "pending call")
    start = int(call["probe_va"], 16)
    fn, = [s for s in symbols.iter_symbols() if s["st_value"] == start and s.name == call["symbol"]]
    require(fn["st_size"] == SIZE and "IndexMapCore" in fn.name, "symbol")
    body, target = image.read(start, SIZE), node.read(START, SIZE)
    t, p = unwind(node, START), unwind(image, start)
    personality, = [s for s in symbols.iter_symbols() if s.name == "rust_eh_personality"]
    require(personality["st_value"] == p["personality"], "personality")
    primary.check_unwind(t, p)
    extents = {r["start"]: r["end"] for r in node.fdes}
    rows, edges = [], {}
    for rel in image.elf.get_section_by_name(".rela.text").iter_relocations():
        off = rel["r_offset"] - start
        if not 0 <= off < SIZE:
            continue
        kind = 2 if off in DATA else 4 if off in CALLS else 9
        add = rel["r_addend"]
        require(rel["r_info_type"] == kind, "relocation class")
        x, y = SITES[off], dest(body, start, off)
        require(dest(target, START, off) == x and edges.setdefault(x, y) == y, "edge")
        sym = symbols.get_symbol(rel["r_info_sym"])
        row = dict(offset=off, width=4, type=kind, addend=add, target_va=hex(x), probe_va=hex(y))
        if kind == 2:
            require(body[off-3:off-1] == b"\x48\x8d" and sym["st_value"] + add + 4 == y, "LEA")
            _, file, ln, other, col = DATA[off]
            row.update(target_location=location(node, x, file, ln, col, True),
                       source_location=location(image, y, file, other, col, False))
        else:
            require(add == -4, "call addend")
            if kind == 9:
                require(body[off-2:off] == b"\xff\x15" and node.relative[x] == SLOTS[x], "GOT")
                x, y = SLOTS[x], image.relative[y]
                row.update(target_helper=hex(x), probe_helper=hex(y))
            else:
                require(body[off-1] == 0xe8, "direct")
            require(NAMES[x] in sym.name, "helper")
            row.update(symbol=sym.name, symbol_size=sym["st_size"])
            if off == 0x471:
                row.update(node_slot=hex(primary.resume(node, x)), probe_slot=hex(primary.resume(image, y)))
            else:
                require(sym["st_value"] == y, "symbol destination")
                row["target_size"] = extents[x] - x
        rows.append(row)
    require(sorted(r["offset"] for r in rows) == sorted(SITES), "fields")
    require(len(edges) == len(set(edges.values())), "unexpected alias")
    drop, = {f["probe_va"] for f in fields if f["target_va"] == "0x392ffe0"}
    require(edges[0x392ffe0] == int(drop, 16), "shared drop")
    m = compare(body, target, rows)
    require(m["relocation_qualified"], "pending bytes")
    return dict(start=START, end=END, symbol=fn.name, source_offset=0,
                parent=dict(call=call, comparison=result, source_sha256=digest(parent),
                            relocations=fields, target=caller[1], source_fde=frame),
                target_body_sha256=digest(target), source_body_sha256=digest(body),
                target_fde=t, source_fde=p, relocations=rows, comparison=m,
                text_sha256=digest(image.elf.get_section_by_name(".text").data())), body
