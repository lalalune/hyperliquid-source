#!/usr/bin/env python3
"""Verify node #115 PDI getters with distinct panic Locations and caller GOT slots."""
import re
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
# start, Rust module, method, Location, caller start, call site, GOT (None for direct calls)
SITES = [
    (0x4201750, "perp_dex", "get", 0x6483E08, 0x54CD990, 0x54CDFF3, 0x64E79B8),
    (0x42017D0, "perp_dex", "get_mut", 0x6483E20, 0x538CD30, 0x538E1A9, 0x64E6B10),
    (0x446B2F0, "clearinghouses", "get", 0x648B990, 0x538CD30, 0x538E1BE, 0x64E5AA8),
    (0x446B370, "clearinghouses", "get", 0x648B990, 0x556A2A0, 0x556A802, 0x64E7B20),
    (0x446B3F0, "clearinghouses", "get_mut", 0x648B9A8, 0x50D3530, 0x50D3D40, 0x64E6AD8),
    (0x55E9310, "clearinghouses", "in_st2", 0x648B990, 0x5909B30, 0x590C1A5, None),
    (0x55E93A0, "clearinghouses", "in_st", 0x648B990, 0x5901DD0, 0x5904445, None),
    (0x5B00E50, "clearinghouses", "by_asset", 0x648B990, 0x5594F60, 0x5596883, None),
    (0x5B00EE0, "clearinghouses", "by_asset_mut", 0x648B9A8, 0x5594F60, 0x5596A75, None),
    (0x5AED6D0, "clearinghouses", "asset_st", 0x648B990, 0x5561980, 0x556309F, None),
    (0x5AED760, "clearinghouses", "asset_st2", 0x648B990, 0x55650B0, 0x55667CF, None),
    (0x5AED7F0, "perp_dex", "asset_st2", 0x6483E08, 0x517B760, 0x517BB70, None),
    (0x5AED880, "perp_dex", "asset_st", 0x6483E08, 0x517A670, 0x517AA80, None),
]
# drop, unwrap text, Debug vtable, path, shared line, mutable line
DATA = {
    "perp_dex": (0x42320D0, 0x7C95FA, 0x6484140, 0x433BB6, 29, 34),
    "clearinghouses": (0x44E0810, 0x7D3212, 0x648C5F8, 0x434C18, 11, 17),
}
FIELDS = [
    (32, 4, lib.ACCESS), (54, 2, ".rodata"), (61, 2, ".data.rel.ro"),
    (68, 2, ".data.rel.ro"), (82, 9, "unwrap_failed"), (95, 4, lib.ACCESS),
    (103, 4, "_Unwind_Resume"), (109, 9, "panic_in_cleanup"),
]


def extent(method):
    if method.startswith(("in_st", "asset_st")):
        return 139
    if "asset" in method:
        return 133
    return 113


def extract(obj, func, method):
    section = obj.get_section(func["st_shndx"])
    body = section.data()
    require(func["st_value"] == 0 and func["st_size"] == len(body) == extent(method), "extent")
    rows = []
    literals = {}
    for r, (off, kind, fragment) in zip(lib.relocations(obj, section), FIELDS, strict=True):
        actual = off + len(body) - 113
        require(r[:3] == (actual, kind, -4) and fragment in r[3] and r[5] == 0, "RELA")
        require(body[actual:actual+4] == bytes(4), "placed field")
        rows.append(dict(offset=actual, width=4, kind=kind, addend=-4, symbol=r[3]))
        if off == 54:
            literals["unwrap"] = r[4].data()
        if off == 61:
            drop, fmt = lib.relocations(obj, r[4])
            require(drop[:3] == (0, 1, 0) and lib.ACCESS in drop[3] and
                    fmt[:3] == (24, 1, 0) and "Debug" in fmt[3] and "3fmt" in fmt[3],
                    "Debug pointers")
            require(r[4].data() == struct.pack("<QQQQ", 0, 112, 16, 0), "Debug layout")
        if off == 68:
            path, = lib.relocations(obj, r[4])
            require(path[:2] == (0, 1) and path[4].name.startswith(".rodata"), "path relocation")
            _, size, line, col = struct.unpack("<QQII", r[4].data())
            literals["location"] = (path[4].data()[path[2]:path[2]+size], line, col)
    return func.name, body, rows, literals


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = "cargo +1.95.0 build --release --offline --locked --quiet"
        print(lib.FLAGS, cmd)
        subprocess.run(cmd.split(), cwd=HERE / "probe", check=True,
                       env=dict(os.environ, RUSTFLAGS=lib.FLAGS, CARGO_TARGET_DIR=tmp))
        found = {}
        for path in (Path(tmp) / "release/deps").glob("dex_index-*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                for module, method in {(s[1], s[2]) for s in SITES}:
                    if f"dex_index{len(module)}{module}{len(method)}{method}17h" in sym.name:
                        require((module, method) not in found, "duplicate symbol")
                        found[module, method] = extract(obj, sym, method)
        require(len(found) == 12, "getter definitions")
        return found


def check_pins(target, pc, pins):
    for (offset, _, _), pin in zip(FIELDS, pins, strict=True):
        require(lib.destination(target, pc, offset + len(target) - 113) == pin, f"redirect at {offset}")


def verify(node, rel, fdes, site, obj):
    pc, module, method, loc, caller, call, slot = site
    symbol, source, fields, literals = obj[module, method]
    drop, message, debug, path, shared, mutable = DATA[module]
    require(fdes[pc] == pc + len(source), "getter FDE")
    target = read(node, pc, len(source), ".text")
    code = read(node, caller, fdes[caller]-caller, ".text")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    op = next(raw for va, _, raw, _ in md.disasm_lite(code, caller) if va == call)
    require(op == "call", "inbound instruction")
    offset = call - caller
    if slot is None:
        require(code[offset] == 0xE8 and lib.destination(code, caller, offset+1) == pc, "direct edge")
    else:
        read(node, slot, 8, ".got")
        require(code[offset:offset+2] == b"\xff\x15" and
                lib.destination(code, caller, offset+2) == slot and rel[slot] == pc, "inbound edge")
    require(literals["unwrap"] == read(node, message, 43, ".rodata"), "unwrap message")
    require(rel[debug] == drop and rel[debug+24] == 0x46EF6D0 and drop in fdes and
            0x46EF6D0 in fdes and read(node, debug+8, 16, ".data.rel.ro") ==
            struct.pack("<QQ", 112, 16), "Debug target")
    name = f"l1/src/dex_registry/{module}.rs".encode()
    line, col = (shared, 29) if not method.endswith("_mut") else (mutable, 33)
    require(literals["location"] == (name, line, col) and rel[loc] == path and
            read(node, loc+8, 16, ".data.rel.ro") == struct.pack("<QII", len(name), line, col)
            and read(node, path, len(name), ".rodata") == name, "panic Location")
    pins = [drop, message, debug, loc, 0x64DF6A0, drop, 0x63F0A50, 0x64DF4C0]
    check_pins(target, pc, pins)
    rows = [dict(r, destination=hex(p)) for r, p in zip(fields, pins)]
    comparison = lib.bp.compare(source, target, rows)
    require(comparison["relocation_qualified"], comparison)
    twin = next(s[3] for s in SITES if s[1] == module and s[3] != loc)
    for i in range(len(target)+1):
        bad = bytearray(target)
        if i == len(target):
            offset = len(target) - 45
            struct.pack_into("<i", bad, offset, twin - (pc + offset + 4))
        else:
            bad[i] ^= 1
        if lib.bp.compare(source, bad, rows)["relocation_qualified"]:
            try:
                check_pins(bad, pc, pins)
            except ValueError:
                continue
            raise ValueError(f"mutation accepted {i}")
    print(hex(call), "->", hex(slot) if slot else "direct", "->", hex(pc), symbol, line, col,
          comparison["raw_equal_bytes"], "raw", len(source), "corruptions and alternate Location rejected")
    return dict(start=pc, end=fdes[pc], caller=caller, call=call, slot=slot, symbol=symbol,
                source_sha256=digest(source), target_sha256=digest(target), relocations=rows,
                comparison=comparison, location=[name.decode(), line, col])


def portable(blob):
    """Drop the hashes rustc derives from the checkout path in symbol names."""
    blob = re.sub(rb"17h[0-9a-f]{16}E", b"17hE", blob)
    return re.sub(rb"Lanon[.][0-9a-f]{32}", b"Lanon", blob)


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
    for slot, function in [(0x64DF6A0, 0x1680C30), (0x64DF4C0, 0x1680CAB)]:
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
    obj = build()
    require(obj == build(), "two clean builds")
    registry = lib.bp.load_registry(ROOT)
    base = HERE.relative_to(ROOT).as_posix()
    doc = dict(compiler=compiler, flags=lib.FLAGS, target_sha256=digest(data), windows=[])
    bodies = bytearray()
    for site in SITES:
        pc, module, method = site[:3]
        record = verify(node, relative, fdes, site, obj)
        w, = [w for w in registry["windows"] if w["target"] == "node115" and
              w["start"] < fdes[pc] and w["end"] > pc]
        require(w["start"] == pc and w["end"] == fdes[pc] and w["component"] == "dex-registry"
                and w["target_body_sha256"] == record["target_sha256"], "registry")
        if args.prepare:
            if method.startswith("asset_st"):
                require(w["source"]["path"].endswith("/placed.bin"), "expected placed predecessor")
            else:
                require(w["source"]["path"] == base+"/bodies.bin" and
                        w["source"]["body_sha256"] == record["source_sha256"], "earlier getter")
        else:
            require(w["source"] == dict(path=base+"/bodies.bin", encoding="binary", offset=len(bodies),
                                        length=extent(method), body_sha256=record["source_sha256"])
                    and w["evidence"] == base+"/records.json" and
                    w["relocations"] == dict(path=w["evidence"],
                        pointer=["windows", len(doc["windows"]), "relocations"]), "new binding")
        bodies.extend(obj[module, method][1])
        doc["windows"].append(record)
    for name, blob in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", bodies)]:
        if args.prepare:
            (HERE / name).write_bytes(blob)
        else:
            require(portable((HERE / name).read_bytes()) == portable(blob) and
                    registry["evidence_sha256"][base+"/"+name] == digest((HERE / name).read_bytes()), name)
    print("Thirteen unique intervals", "before replacement" if args.prepare else "after replacement")


if __name__ == "__main__":
    main()
