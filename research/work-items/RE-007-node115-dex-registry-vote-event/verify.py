#!/usr/bin/env python3
"""Replay the lower vote caller with its actual RELA symbols and node bindings."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
import rebuild as r

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "limits", HERE.parent / "RE-007-node115-dex-registry-limits" / "verify.py")
limits = importlib.util.module_from_spec(spec)
spec.loader.exec_module(limits)
require, read, dest = limits.require, limits.read, limits.destination
START, END = 0x2C02DD0, 0x2C03083
ERROR = "drop_in_place$LT$support..L1Error$GT$"
# Rust symbol fragment, ELF relocation kind, target VA, optional GOT pointee.
PINS = {
    0x06A: ("support9vote_step", 9, 0x64E7A68, 0x44D7B10),
    0x0BE: (".LCPI", 2, 0x4599A0, None),
    0x0DB: (ERROR, 4, 0x44E0810, None),
    0x0EC: (".LCPI", 2, 0x451210, None),
    0x0F4: (".LCPI", 2, 0x450170, None),
    0x108: (".LCPI", 2, 0x4599A0, None),
    0x144: ("_rjem_malloc", 9, 0x64DF480, 0x6355830),
    0x1A8: ("memcpy", 9, 0x64DF508, None),
    0x1C3: ("support4Sink4emit", 9, 0x64E6AD0, 0x3FBB2A0),
    0x24C: ("handle_alloc_error", 9, 0x64DF490, 0x141E251),
    0x25C: (".rodata", 2, 0x7D3212, None),
    0x263: (".data.rel.ro", 2, 0x648C5F8, None),
    0x26A: (".data.rel.ro", 2, 0x648B990, None),
    0x27A: ("13unwrap_failed", 9, 0x64DF6A0, 0x1680C30),
    0x289: (ERROR, 4, 0x44E0810, None),
    0x291: ("_Unwind_Resume", 4, 0x63F0A50, None),
    0x297: ("16panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
    0x2A7: ("drop_in_place$LT$support..Ev$GT$", 4, 0x2C97170, None),
    0x2AF: ("_Unwind_Resume", 4, 0x63F0A50, None),
}


def check_fields(body):
    for off, (_, _, va, _) in PINS.items():
        require(dest(body, START, off) == va, f"redirect at +{off:#x}")


def check_node(node, fdes):
    require(fdes[START] == END, "vote extent")
    for caller, site in [(0x2BDBAA0, 0x2BDBD73), (0x2C08130, 0x2C08451)]:
        call = read(node, site, 5, ".text")
        require(caller <= site and site+5 <= fdes[caller] and call[0] == 0xE8
                and dest(call, site, 1) == START, "vote call")
        print(f"caller {caller:#x} site {site:#x} {call.hex()} -> {START:#x}")
    dyn = node.get_section_by_name(".rela.dyn")
    symbols = node.get_section(dyn["sh_link"])
    relative = {}
    for rel in dyn.iter_relocations():
        if rel["r_info_type"] == 8 and rel["r_info_sym"] == 0:
            relative[rel["r_offset"]] = rel["r_addend"]
        if rel["r_offset"] == 0x64DF508:
            require(rel["r_info_type"] == 6 and rel["r_addend"] == 0, "memcpy GLOB_DAT")
            relative[0x64DF508] = symbols.get_symbol(rel["r_info_sym"]).name
    for name, kind, va, callee in PINS.values():
        if kind == 9:
            read(node, va, 8, ".got")
            if name == "memcpy":
                require(relative[va] == name, "memcpy import")
            else:
                require(relative[va] == callee and callee in fdes, "GOT pointee")
        elif kind == 4 and name != "_Unwind_Resume":
            require(va in fdes, "direct callee")
    require(relative[0x648B990] == 0x434C18 and relative[0x648C5F8] == 0x44E0810
            and relative[0x648C610] == 0x46EF6D0 and 0x46EF6D0 in fdes, "Location / Debug")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63F0A50, 2) == 0x64EE178, "PLT")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    syms = node.get_section(table["sh_link"])
    require([syms.get_symbol(x["r_info_sym"]).name for x in table.iter_relocations()
             if x["r_offset"] == 0x64EE178 and x["r_info_type"] == 7] == ["_Unwind_Resume"], "jump slot")
    target = read(node, START, END-START, ".text")
    check_fields(target)
    return target


def check_data(obj, section, offset, node, va):
    data = section.data()
    if va == 0x648B990:
        path, = limits.relocations(obj, section)
        require(path[:2] == (0, 1) and len(data) == 24 and data[8:] ==
                read(node, va+8, 16, ".data.rel.ro") == struct.pack("<QII", 37, 11, 29)
                and path[4].data()[path[2]:path[2]+37] == read(node, 0x434C18, 37, ".rodata")
                == b"l1/src/dex_registry/clearinghouses.rs", "Location")
    elif va == 0x648C5F8:
        drop, fmt = limits.relocations(obj, section)
        require(drop[:3] == (0, 1, 0) and ERROR in drop[3] and fmt[:3] == (24, 1, 0)
                and "Debug" in fmt[3] and "3fmt" in fmt[3] and len(data) == 32
                and data[8:24] == read(node, va+8, 16, ".data.rel.ro")
                == struct.pack("<QQ", 112, 16), "Debug vtable")
    else:
        size = {0x451210: 16, 0x450170: 16, 0x4599A0: 8, 0x7D3212: 43}[va]
        require(section.name.startswith(".rodata") and data[offset:offset+size]
                == read(node, va, size, ".rodata"), "literal")


def build(node):
    with tempfile.TemporaryDirectory(dir=r.REPO_ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_BUILD_JOBS="6",
                   RUSTFLAGS="-C save-temps --remap-path-prefix=src=l1/src/dex_registry")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                       cwd=HERE / "probe", env=env, check=True)
        matches = []
        for file in Path(tmp, "release/deps").glob("dexreg_vote_event-*.rcgu.o"):
            blob = file.read_bytes()
            if not blob.startswith(b"\x7fELF"):
                continue
            obj = ELFFile(io.BytesIO(blob))
            for fn in obj.get_section_by_name(".symtab").iter_symbols():
                if fn["st_info"]["type"] == "STT_FUNC" and "vote_event11dexreg_vote17h" in fn.name:
                    matches.append((obj, fn))
        (obj, fn), = matches
        section = obj.get_section(fn["st_shndx"])
        body = section.data()
        require(fn["st_value"] == 0 and fn["st_size"] == len(body) == END-START, "symbol extent")
        rows = []
        for off, kind, add, symbol, ref, value in limits.relocations(obj, section):
            name, expected, va, callee = PINS[off]
            require(name in symbol and kind == expected and add == -4
                    and body[off:off+4] == bytes(4), "source relocation")
            if kind == 2:
                check_data(obj, ref, value, node, va)
            rows.append((dict(offset=off, width=4, type=kind, addend=add), symbol, value))
        require([row["offset"] for row, _, _ in rows] == list(PINS), "operand set")
        return body, rows


def main():
    data = r.BINARY_PATH.read_bytes()
    require(limits.digest(data) == r.EXPECTED_BINARY_SHA256, "digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "rustc")
    print(HERE.name, limits.digest(data), version)
    node = ELFFile(io.BytesIO(data))
    fdes = r.load_fde_map()
    target = check_node(node, fdes)
    (r.REPO_ROOT / "work").mkdir(exist_ok=True)
    body, rows = build(node)
    require((body, rows) == build(node), "clean builds differ")
    doc = json.loads(r.RECORDS_PATH.read_bytes())
    rec, = doc["records"]
    require(body == r.BODIES_PATH.read_bytes() and rec["relocations"] == [x[0] for x in rows],
            "committed bytes or RELA")
    r.verify_records(doc, body, data, fdes, live_units=None)
    print("Two clean builds agree", limits.digest(body), "raw 616/691, outside RELA 615/615")
    for row, symbol, value in rows:
        off = row["offset"]
        _, _, va, callee = PINS[off]
        print(f"+{off:#x} {symbol} +{value:#x} -> {va:#x}" + (f" -> {callee:#x}" if callee else ""))
        bad = bytearray(target)
        bad[off] ^= 1
        require(r.bp.compare(body, bad, rec["relocations"])["relocation_qualified"], "control mask")
        try:
            check_fields(bad)
        except ValueError:
            continue
        raise ValueError("masked change accepted")
    registry = r.bp.load_registry(r.REPO_ROOT)
    window, = [w for w in registry["windows"] if w["target"] == "node115"
               and w["start"] < END and START < w["end"]]
    base = HERE.relative_to(r.REPO_ROOT).as_posix()
    require(window["source"]["path"] == f"{base}/bodies.bin" and window["source"]["offset"] == 0
            and window["relocations"] == dict(path=f"{base}/records.json", pointer=["records", 0, "relocations"])
            and all(registry["evidence_sha256"][f"{base}/{file.name}"] == limits.digest(file.read_bytes())
                    for file in (r.BODIES_PATH, r.RECORDS_PATH)), "registry evidence")
    require(window["id"] == rec["id"] and window["component"] == "dex-registry"
            and (window["start"], window["end"]) == (START, END)
            and window["source"]["body_sha256"] == limits.digest(body)
            and window["target_body_sha256"] == limits.digest(target), "window")
    print("Unique lower interval, 19 masked redirects rejected,",
          r.run_negative_controls(doc, body, data, fdes), "original controls passed")


if __name__ == "__main__":
    main()
