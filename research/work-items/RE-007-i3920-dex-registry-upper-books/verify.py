#!/usr/bin/env python3
"""Verify node #115 DEX book selectors and their two independent panic sites."""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location(
    "limits", HERE.parent / "RE-007-node115-dex-registry-limits/verify.py")
lib = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lib)
read, require, digest = lib.read, lib.require, lib.digest
FLAGS = "-C save-temps --remap-path-prefix=src=l1/src"
# Method, FDE start, caller start and direct call.
SITES = [
    ("write_st", 0x5AEDF90, 0x5561980, 0x55631B4),
    ("write_st2", 0x5AEE050, 0x55650B0, 0x55668E4),
    ("read_st2", 0x5B03A10, 0x54413E0, 0x5441455),
    ("read_st", 0x5B03AE0, 0x543F7C0, 0x543F835),
]
LOCATIONS = {
    0x6483E08: (0x433BB6, b"l1/src/dex_registry/perp_dex.rs", 29, 29),
    0x6483E20: (0x433BB6, b"l1/src/dex_registry/perp_dex.rs", 34, 33),
    0x64B6648: (0x44E6B2, b"l1/src/books.rs", 14, 16),
    0x64B6660: (0x44E6B2, b"l1/src/books.rs", 19, 47),
}
GOT = {0x64DF6A0: 0x1680C30, 0x64DF4C0: 0x1680CAB,
       0x64DF830: 0x1680C10, 0x64DF620: 0x1680CBF}
DROP = (4, lib.ACCESS, 0x42320D0)
TEXT = (2, ".rodata", 0x7C95FA)
DEBUG = (2, ".data.rel.ro", 0x6484140)
UNWRAP = (9, "result13unwrap_failed", 0x64DF6A0)
RESUME = (4, "_Unwind_Resume", 0x63F0A50)
CLEANUP = (9, "panic_in_cleanup", 0x64DF4C0)
WRITE = {
    0x4B: DROP, 0x72: (2, ".data.rel.ro", 0x64B6660),
    0x78: (9, "option13unwrap_failed", 0x64DF830),
    0x85: TEXT, 0x8C: DEBUG, 0x93: (2, ".data.rel.ro", 0x6483E20),
    0xA1: UNWRAP, 0xAE: DROP, 0xB6: RESUME, 0xBC: CLEANUP,
}
READ = {
    0x4B: DROP, 0x7B: TEXT, 0x82: DEBUG, 0x89: (2, ".data.rel.ro", 0x6483E08),
    0x97: UNWRAP, 0xA0: (2, ".data.rel.ro", 0x64B6648),
    0xA9: (9, "panic_bounds_check", 0x64DF620),
    0xB4: DROP, 0xBC: RESUME, 0xC2: CLEANUP,
}


def fields(method):
    return WRITE if method.startswith("write") else READ


def extent(method):
    return max(fields(method)) + 4


def extract(obj, func, method, node):
    section = obj.get_section(func["st_shndx"])
    body = section.data()
    require(func["st_value"] == 0 and func["st_size"] == len(body) == extent(method), "extent")
    rows = []
    for r, (off, (kind, fragment, dest)) in zip(lib.relocations(obj, section), fields(method).items(), strict=True):
        require(r[:3] == (off, kind, -4) and fragment in r[3] and r[5] == 0, "RELA")
        require(body[off:off+4] == bytes(4), "placed field")
        rows.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=r[3],
                         destination=hex(dest), got_pointee=hex(GOT[dest]) if dest in GOT else None))
        if dest == TEXT[2]:
            require(r[4].data() == read(node, dest, 43, ".rodata"), "unwrap text")
        if dest == DEBUG[2]:
            drop, fmt = lib.relocations(obj, r[4])
            require(drop[:3] == (0, 1, 0) and lib.ACCESS in drop[3] and
                    fmt[:3] == (24, 1, 0) and "Debug" in fmt[3] and "3fmt" in fmt[3],
                    "Debug pointers")
            require(r[4].data() == struct.pack("<QQQQ", 0, 112, 16, 0), "Debug layout")
        if dest in LOCATIONS:
            ptr, name, line, col = LOCATIONS[dest]
            path, = lib.relocations(obj, r[4])
            require(path[:2] == (0, 1) and path[4].name.startswith(".rodata"), "path relocation")
            require(r[4].data() == struct.pack("<QQII", 0, len(name), line, col)
                    and path[4].data()[path[2]:path[2]+len(name)] == name, "source Location")
    return func.name, body, rows


def build(node):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = "cargo +1.95.0 build --release --offline --locked --quiet"
        print(FLAGS, cmd)
        subprocess.run(cmd.split(), cwd=HERE / "probe", check=True,
                       env=dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=tmp))
        found = {}
        for path in (Path(tmp) / "release/deps").glob("dex_books-*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                for method, *_ in SITES:
                    if f"dex_books{len(method)}{method}17h" in sym.name:
                        require(method not in found, "duplicate method")
                        found[method] = extract(obj, sym, method, node)
        require(len(found) == len(SITES), "missing method")
        return found


def check_pins(target, pc, pins):
    for offset, (_, _, pin) in pins.items():
        require(lib.destination(target, pc, offset) == pin, f"redirect at {offset}")


def verify(node, fdes, site, obj):
    method, pc, caller, call = site
    symbol, source, rows = obj[method]
    require(fdes[pc] == pc + len(source), "getter FDE")
    target = read(node, pc, len(source), ".text")
    code = read(node, caller, fdes[caller]-caller, ".text")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    op = next(raw for va, _, raw, _ in md.disasm_lite(code, caller) if va == call)
    require(op == "call", "inbound instruction")
    offset = call - caller
    require(code[offset] == 0xE8 and lib.destination(code, caller, offset+1) == pc, "direct edge")
    pins = fields(method)
    check_pins(target, pc, pins)
    comparison = lib.bp.compare(source, target, rows)
    require(comparison["relocation_qualified"], comparison)
    mutations = []
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        mutations.append(bad)
    for off, (_, _, dest) in pins.items():
        if dest in LOCATIONS:
            twin, = [k for k, v in LOCATIONS.items() if v[0] == LOCATIONS[dest][0] and k != dest]
            bad = bytearray(target)
            struct.pack_into("<i", bad, off, twin - (pc + off + 4))
            mutations.append(bad)
    require(len(mutations) == len(source)+2, "control count")
    for bad in mutations:
        if lib.bp.compare(source, bad, rows)["relocation_qualified"]:
            try:
                check_pins(bad, pc, pins)
            except ValueError:
                continue
            raise ValueError("altered target accepted")
    print(hex(call), "->", hex(pc), symbol, comparison["raw_equal_bytes"], "raw",
          len(source), "corruptions and both alternate Locations rejected")
    return dict(start=pc, end=fdes[pc], caller=caller, call=call, symbol=symbol,
                source_sha256=digest(source), target_sha256=digest(target), relocations=rows,
                comparison=comparison)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(compiler.startswith("rustc 1.95.0 "), compiler)
    data = lib.BINARY_PATH.read_bytes()
    require(digest(data) == lib.EXPECTED_BINARY_SHA256, "target")
    print(HERE.name, digest(data), compiler, "capstone", capstone.__version__)
    node = ELFFile(io.BytesIO(data))
    fdes = lib.load_fde_map()
    relative = {r["r_offset"]: r["r_addend"] for r in
                node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    for loc, (ptr, name, line, col) in LOCATIONS.items():
        require(relative[loc] == ptr and read(node, ptr, len(name), ".rodata") == name and
                read(node, loc+8, 16, ".data.rel.ro") == struct.pack("<QII", len(name), line, col),
                "target Location")
    debug, drop = DEBUG[2], DROP[2]
    require(relative[debug] == drop and relative[debug+24] == 0x46EF6D0 and drop in fdes and
            0x46EF6D0 in fdes and read(node, debug+8, 16, ".data.rel.ro") ==
            struct.pack("<QQ", 112, 16), "Debug target")
    for slot, function in GOT.items():
        read(node, slot, 8, ".got")
        require(relative[slot] == function and function in fdes, "panic GOT")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and lib.destination(stub, 0x63F0A50, 2) == 0x64EE178, "PLT")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    symbols = node.get_section(table["sh_link"])
    require([symbols.get_symbol(r["r_info_sym"]).name for r in table.iter_relocations()
             if r["r_offset"] == 0x64EE178 and r["r_info_type"] == 7] == ["_Unwind_Resume"], "jump slot")
    (ROOT / "work").mkdir(exist_ok=True)
    obj = build(node)
    require(obj == build(node), "two clean builds")
    registry = lib.bp.load_registry(ROOT)
    base = HERE.relative_to(ROOT).as_posix()
    doc = dict(compiler=compiler, flags=FLAGS, target_sha256=digest(data), windows=[])
    bodies = bytearray()
    for site in SITES:
        method, pc = site[:2]
        record = verify(node, fdes, site, obj)
        w, = [w for w in registry["windows"] if w["target"] == "node115" and
              w["start"] < fdes[pc] and w["end"] > pc]
        require(w["start"] == pc and w["end"] == fdes[pc] and w["component"] == "dex-registry"
                and w["target_body_sha256"] == record["target_sha256"], "registry")
        if args.prepare:
            require(w["source"]["path"].endswith("/placed.bin"), "expected placed predecessor")
        else:
            require(w["source"] == dict(path=base+"/bodies.bin", encoding="binary", offset=len(bodies),
                                        length=extent(method), body_sha256=record["source_sha256"])
                    and w["evidence"] == base+"/records.json" and
                    w["relocations"] == dict(path=w["evidence"],
                        pointer=["windows", len(doc["windows"]), "relocations"]), "new binding")
        bodies.extend(obj[method][1])
        doc["windows"].append(record)
    for name, blob in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", bodies)]:
        if args.prepare:
            (HERE / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob and
                    registry["evidence_sha256"][base+"/"+name] == digest(blob), name)
    print("Four unique intervals", "before replacement" if args.prepare else "after replacement")


if __name__ == "__main__":
    main()
