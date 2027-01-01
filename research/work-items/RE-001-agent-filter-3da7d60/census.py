"""RE-001 #3914. Static parent, named expiry predicate and removal fold, Linux node #115."""
import argparse
import struct
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
reader = HERE.parent / "RE-001-agent-approve-3be8990/census.py"
spec = importlib.util.spec_from_file_location("primary", reader)
primary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(primary)
from byte_progress import compare, digest, require

Image, dest = primary.Image, primary.dest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARENT, FILTER, FOLD = 0x3d97260, 0x3da7d60, 0x3d3a760
GROW, FREE, MOVE, CMP = 0x64e9588, 0x64df4a0, 0x64df568, 0x64dfb50
ERROR, MALLOC, RESUME = 0x64df498, 0x64df480, 0x63f0a50
IMPORTS = {MOVE: "memmove", CMP: "memcmp"}
SLOTS = {GROW: 0x43bc600, FREE: 0x635de30, ERROR: 0x141e264, MALLOC: 0x6355830}
NAMES = {PARENT: "10retain_mut17", FILTER: "retain_in_order28_", FOLD: "4fold17",
         0x4716520: "12get_index_of17", 0x3d83c80: "Bucket", 0x370e9c0: "12insert_entry17",
         GROW: "8grow_one17", FREE: "_rjem_sdallocx", ERROR: "12handle_error",
         MALLOC: "_rjem_malloc", RESUME: "_Unwind_Resume", **IMPORTS}
# Probe displacements, in instruction order. Both loops have identical call positions.
SITES = {
    PARENT: {0x37: FILTER, 0x5e: 0x3d83c80, 0xcc: FILTER, 0x109: FREE,
             0x125: FREE, 0x15b: MOVE, 0x16a: RESUME},
    FILTER: {0x24: 0x4716520, 0xd3: GROW, 0x109: FREE, 0x1bc: GROW,
             0x1f9: FREE, 0x25f: ERROR, 0x292: MALLOC, 0x358: FOLD,
             0x378: ERROR, 0x3a1: MOVE, 0x3cc: FREE, 0x3d4: RESUME},
    FOLD: {0x2f: CMP, 0x85: 0x370e9c0, 0x184: FREE, 0x1bf: FREE, 0x1c7: RESUME},
}
SIZES = {PARENT: 366, FILTER: 984, FOLD: 459}


# Check three additional immediate helpers in the same ELF, without registering them.
DROP, INSERT, HANDLE = 0x3d83c80, 0x370e9c0, 0x141e264
SIZES.update({DROP: 120, INSERT: 277, HANDLE: 21})
SLOTS.update({0x64df490: 0x141e251, 0x64df6b0: 0x141e280, 0x64df730: 0x1680e60})
NAMES.update({HANDLE: NAMES[ERROR], 0x64df490: "18handle_alloc_error", 0x64df6b0: "17capacity_overflow",
              0x64df730: "5panic", 0x34bd400: "16insert_recursing"})
DATA = {0x4585c0: bytes.fromhex("488d3d"), 0x6465080: bytes.fromhex("488d15")}
SITES.update({
    DROP: {0x20: FREE, 0x6a: FREE},
    INSERT: {0x54: 0x34bd400, 0x76: MALLOC, 0xf8: 0x64df490, 0xff: 0x4585c0,
             0x106: 0x6465080, 0x111: 0x64df730},
    HANDLE: {0xb: 0x64df6b0, 0x11: 0x64df490},
})


LOOKUP, WRITE, CORE = 0x4716520, 0x45927a0, 0x3ed2380
SIZES.update({LOOKUP: 421, WRITE: 471})
SITES[LOOKUP] = {0x5a: 0x4522f0, 0x6c: 0x4511c0, 0xa1: WRITE, 0x199: CORE}
SITES[WRITE] = {}
NAMES.update({WRITE: "13DefaultHasher", CORE: "12get_index_of17"})
CONSTANTS = {0x4522f0: "75657370656d6f736172656e6567796c",
             0x4511c0: "6d6f646e61726f647365747962646574"}
DATA.update({va: bytes.fromhex("660fef0d") for va in CONSTANTS})


HB = "hashbrown-0.15.2/src/raw/mod.rs"
LOCATIONS = {
    0x647a958: (HB, 89, 9), 0x647a970: (HB, 1886, 29),
    0x647a850: ("indexmap/src/map/core.rs", 59, 35), 0x647a940: (HB, 88, 9),
}
DATA.update({ptr: bytes.fromhex("488d15" if ptr == 0x647a850 else "488d3d") for ptr in LOCATIONS})
SIZES[CORE] = 290
SITES[CORE] = {226: 0x647a958, 232: 0x64df520, 254: 0x647a970, 260: 0x64df520,
               267: 0x647a850, 273: 0x64df620, 280: 0x647a940, 286: 0x64df520}
SLOTS.update({0x64df520: 0x1681da0, 0x64df620: 0x1680cbf})
NAMES.update({0x64df520: "24panic_const_add_overflow", 0x64df620: "18panic_bounds_check"})


def location(image, address, location, target):
    name, line, col = LOCATIONS[location]
    suffix = ("/z_vendor/" + name if target else
              "/vendor/" + name.replace("indexmap/", "indexmap-2.7.1/"))
    n, ln, c = struct.unpack("<QII", image.read(address+8, 16))
    require(n <= 512 and (line, col) == (ln, c), "panic location")
    require(image.read(image.relative[address], n).endswith(suffix.encode()), "panic path")
    return [suffix, ln, c]


def assertion(image, va, message):
    if message:
        text = image.read(va, 32)
        require(text == b"assertion failed: idx < CAPACITY", "assertion")
        return text.decode()
    n, line, col = struct.unpack("<QII", image.read(va+8, 16))
    require((n, line, col) == (91, 670, 9), "location fields")
    path = image.read(image.relative[va], n)
    require(path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs", "path")
    return [path.decode(), line, col]


def plain_frame(image, va, size):
    hits = [v for v in image.fdes if v["start"] == va]
    require(len(hits) == 1, "plain frame FDE missing or duplicated")
    f = hits[0]
    require(f["end"] == va + size and f["lsda"] is None, "plain frame")
    for key in ("cie", "fde"):
        length, = struct.unpack("<I", image.read(f[key], 4))
        f[key + "_hex"] = image.read(f[key], length + 4).hex()
    return f


def metadata(image, addr, key):
    if key in (DROP, INSERT, HANDLE, LOOKUP, WRITE, CORE):
        return plain_frame(image, addr, SIZES[key])
    f = image.extent(addr, SIZES[key])
    header = image.read(f["lsda"], 4)
    require(header == bytes([255, 255, 1, {PARENT: 17, FILTER: 23, FOLD: 11}[key]]), "LSDA")
    f["lsda_hex"] = image.read(f["lsda"], 4 + header[3]).hex()
    f["personality_slot"] = dest(bytes.fromhex(f["cie_hex"]), f["cie"], 19) - 4
    f["personality"] = image.relative[f["personality_slot"]]
    return f


def imported(img, slot, name):
    rel, = [r for r in img.elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == slot]
    require(rel["r_info_type"] == 6 and
            img.elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == name,
            "import mismatch")


def check_call(body, base, offset, endpoint, indirect):
    if len(body) == SIZES[LOOKUP] and offset in (0x5a, 0x6c):
        require(body[offset-4:offset] == DATA[SITES[LOOKUP][offset]] and
                dest(body, base, offset) == endpoint, "pxor")
        return
    if len(body) == SIZES[CORE] and SITES[CORE][offset] in LOCATIONS:
        require(body[offset-3:offset] == DATA[SITES[CORE][offset]] and
                dest(body, base, offset) == endpoint, "location lea")
        return
    if offset in (0xff, 0x106):
        expected = SITES[INSERT][offset]
        require(body[offset-3:offset] == DATA[expected] and dest(body, base, offset) == endpoint, "lea")
        return
    opcode = b"\xff\x15" if indirect else b"\xe8"
    if indirect and offset == 0x20:
        opcode = bytes.fromhex("4c8b2d")
        require(body[0x49:0x4c] == bytes.fromhex("41ffd5"), "deallocation through r13")
    if indirect and offset == 0x6a:
        opcode = bytes.fromhex("ff25")
    if indirect and offset == 0x2f:
        opcode = bytes.fromhex("4c8b25")
        require(body[0x10a:0x10d] == bytes.fromhex("41ffd4"), "memcmp through r12")
    require(body[offset-len(opcode):offset] == opcode, f"call opcode {base:x}+{offset:x}")
    require(dest(body, base, offset) == endpoint, "callee changed")


def controls(source, target, fields, va):
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        require(not compare(source, changed, fields)["relocation_qualified"] or
                any(dest(changed, va, o) != x for o, x in SITES[va].items()), "undetected flip")
    for bad in (source[:-1], source + b"\0"):
        try:
            compare(bad, target, fields)
        except ValueError:
            continue
        raise ValueError("extent accepted")
    return dict(byte_flips=len(target), extent_changes=2)


def inspect(node, path):
    probe = Image(path)
    syms = probe.elf.get_section_by_name(".symtab")
    funcs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    rels = list(probe.elf.get_section_by_name(".rela.text").iter_relocations())
    personality, = [s for s in funcs if s.name == "rust_eh_personality"]
    extents = {f["start"]: f["end"] for f in node.fdes}
    edges, records, bodies = {}, [], bytearray()
    for va, size in SIZES.items():
        fn, = [s for s in funcs if NAMES[va] in s.name and s["st_size"] == size
               and (va != CORE or s["st_value"] == edges[CORE])]
        start = fn["st_value"]
        require(edges.setdefault(va, start) == start, "wrong child")
        a, b = node.read(va, size), probe.read(start, size)
        t, p = metadata(node, va, va), metadata(probe, start, va)
        if va in (DROP, INSERT, HANDLE, LOOKUP, WRITE, CORE):
            require(t["cie_hex"] == p["cie_hex"], "plain CIE")
            require(bytes.fromhex(t["fde_hex"])[12:].rstrip(b"\0") ==
                    bytes.fromhex(p["fde_hex"])[12:].rstrip(b"\0"), "plain CFI")
        else:
            require(t["personality"] == 0x5cad7b0 and p["personality"] == personality["st_value"], "personality")
            for key in ("cie_hex", "fde_hex", "lsda_hex"):
                x, y = bytes.fromhex(t[key]), bytes.fromhex(p[key])
                if key == "cie_hex":
                    require(x[:19]+x[23:] == y[:19]+y[23:], "CIE")
                elif key == "fde_hex":
                    require(x[12:17] == y[12:17] and x[21:].rstrip(b"\0") == y[21:].rstrip(b"\0"), "CFI")
                else:
                    require(x == y, "LSDA drift")
        rows = []
        for r in rels:
            off = r["r_offset"] - start
            if not 0 <= off < size:
                continue
            x = SITES[va][off]
            toff = off
            y = dest(b, start, off)
            indirect = x in SLOTS or x in IMPORTS
            kind = 2 if x in DATA else 9 if indirect else 4
            require(r["r_info_type"] == kind and r["r_addend"] == -4, "relocation")
            check_call(a, va, toff, x, indirect)
            check_call(b, start, off, y, indirect)
            require(edges.setdefault(x, y) == y, "inconsistent destination")
            sym = syms.get_symbol(r["r_info_sym"])
            require(x in DATA or NAMES[x] in sym.name, "symbol")
            row = dict(offset=off, target_offset=toff, width=4, type=kind, addend=-4,
                       target_va=hex(x), probe_va=hex(y), symbol=sym.name, symbol_size=sym["st_size"])
            if x in CONSTANTS:
                require(sym["st_value"] == y and node.read(x, 16) == probe.read(y, 16)
                        == bytes.fromhex(CONSTANTS[x]), "hasher constant")
                row["constant_hex"] = CONSTANTS[x]
            elif x in LOCATIONS:
                require(sym["st_value"] == y, "location symbol")
                row.update(node_location=location(node, x, x, True),
                           probe_location=location(probe, y, x, False))
            elif x in DATA:
                require(sym["st_value"] == y, "data address")
                row["assertion"] = assertion(node, x, off == 0xff)
                require(row["assertion"] == assertion(probe, y, off == 0xff), "data mismatch")
            elif x in IMPORTS:
                for image, slot in [(node, x), (probe, y)]:
                    imported(image, slot, NAMES[x])
            elif x == RESUME:
                row.update(node_slot=hex(primary.resume(node, x)), probe_slot=hex(primary.resume(probe, y)))
            else:
                if x in SLOTS:
                    require(node.relative[x] == SLOTS[x], "node slot")
                    x, y = SLOTS[x], probe.relative[y]
                    if x == HANDLE:
                        require(edges.setdefault(x, y) == y, "error handler")
                    row.update(node_helper=hex(x), probe_helper=hex(y))
                require(sym["st_value"] == y, "symbol address")
                row["target_size"] = extents[x] - x
            rows.append(row)
        require(sorted(r["offset"] for r in rows) == sorted(SITES[va]), "relocation coverage")
        result = compare(b, a, rows)
        require(result["relocation_qualified"], "non-relocation drift")
        tests = controls(b, a, rows, va)
        for r in rows:
            for body, base, key in ((a, va, "target_va"), (b, start, "probe_va")):
                try:
                    check_call(body, base, r["offset"], int(r[key], 16)+1, r["type"] == 9)
                except ValueError:
                    continue
                raise ValueError("wrong destination passed")
        tests["redirected_fields"] = 2 * len(rows)
        records.append(dict(start=va, end=va+size, symbol=fn.name, source_offset=len(bodies),
                            target_body_sha256=digest(a), source_body_sha256=digest(b),
                            target_fde=t, source_fde=p, calls=rows, comparison=result, controls=tests))
        bodies.extend(b)
    require(len(edges) == len(set(edges.values())), "unexpected alias")
    return records, bytes(bodies), digest(probe.elf.get_section_by_name(".text").data())


WINDOW_PREFIX = "node115-i3914-agent-filter-"


def build_delta(records, bodies_sha, census_sha):
    rec = records[1]
    require(rec["start"] == FILTER and rec["comparison"]["relocation_qualified"], "filter")
    path = HERE.relative_to(ROOT).as_posix()
    binary, evidence = path + "/bodies.bin", path + "/census.json"
    lookup = records[6]
    require(lookup["start"] == LOOKUP and lookup["comparison"]["relocation_qualified"], "lookup")
    query = dict(
        id=WINDOW_PREFIX+"4716520", component="l1-shared", dependency="vendored-crates", target="node115",
        label="IndexMap::get_index_of for the named-agent owner set (0x4716520)",
        start=LOOKUP, end=lookup["end"], target_body_sha256=lookup["target_body_sha256"],
        source=dict(path=binary, encoding="binary", offset=lookup["source_offset"], length=SIZES[LOOKUP],
                    body_sha256=lookup["source_body_sha256"]),
        source_kind="Rust 1.95.0 IndexMap 2.7.1 with 20-byte keys, ThinLTO",
        boundary_basis="Full node115 FDE and linked Rust symbol and FDE, two constants and two callees",
        evidence=evidence, relocations=dict(path=evidence, pointer=["records", 6, "calls"]))
    return dict(windows=[query], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == SHA, "target")
    callers = [(0x3be8064, 0x3ed3100), (0x3ed3120, PARENT),
               (0x3d96fd6, FOLD), (0x3d97199, FOLD)]
    for addr, target in callers:
        check_call(node.read(addr, 5), addr, 1, target, False)
    first, second = [inspect(node, args.directory/d/"release/pending_prune") for d in ("first", "second")]
    require(first == second, "build drift")
    records, bodies, text_sha = first
    doc = dict(target_sha256=SHA, text_sha256=text_sha, callers=callers, records=records)
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name+" drift")
    print(SHA, "two builds agree", text_sha)
    for r in records:
        m = r["comparison"]
        print(hex(r["start"]), m["raw_equal_bytes"], "/", m["bytes"], "raw,",
              m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"], "outside aligned fields",
              r["controls"])


if __name__ == "__main__":
    main()
