#!/usr/bin/env python3
"""Bind all nine node #115 PDI dispatch fields and check the calling convention."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    impl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(impl)
    return impl


r = module("pdi_dispatch", HERE / "rebuild.py")
lib = module("limits", HERE.parent / "RE-007-node115-dex-registry-limits/verify.py")
read, require, dest = lib.read, lib.require, lib.destination
START, END = 0x2A88A20, 0x2A88AEA
DROP = "drop_in_place$LT$main..L1Err$GT$"
PINS = {
    0x3C: (DROP, 4, 0x44E0810),
    0x82: ("Exchange13inner_2a88650", 4, 0x2A88650),
    0x8F: (".rodata", 2, 0x7D3212),
    0x96: (".data.rel.ro", 2, 0x648C5F8),
    0x9D: (".data.rel.ro", 2, 0x648B990),
    0xAB: ("13unwrap_failed", 9, 0x64DF6A0),
    0xB8: (DROP, 4, 0x44E0810),
    0xC0: ("_Unwind_Resume", 4, 0x63F0A50),
    0xC6: ("16panic_in_cleanup", 9, 0x64DF4C0),
}


def check_fields(target):
    for off, (_, _, va) in PINS.items():
        require(dest(target, START, off) == va, f"redirect at +{off:#x}")


def check_target(node, fdes):
    require(fdes[START] == END and 0x2A88650 in fdes, "FDEs")
    caller, site = 0x2C65980, 0x2C65D16
    code = read(node, 0x2C65CF1, site+5-0x2C65CF1, ".text")
    # Copy a dword and a vector from [r15+16] and [r15], then pass their address.
    require(caller < site < fdes[caller]-5 and code[:-4] == bytes.fromhex(
        "418b471089842490000000410f10070f29842480000000488db424800000004889df4c89f2e8")
        and dest(code, 0x2C65CF1, len(code)-4) == START, "20-byte argument / caller")
    print(f"caller {caller:#x} site {site:#x} -> {START:#x}", code.hex())
    rel = {x["r_offset"]: x["r_addend"] for x in node.get_section_by_name(".rela.dyn").iter_relocations()
           if x["r_info_type"] == 8 and x["r_info_sym"] == 0}
    for slot, function in [(0x64DF6A0, 0x1680C30), (0x64DF4C0, 0x1680CAB),
                           (0x648C5F8, 0x44E0810), (0x648C610, 0x46EF6D0)]:
        read(node, slot, 8, ".got" if slot >= 0x64DF000 else ".data.rel.ro")
        require(rel[slot] == function and function in fdes, "GOT / Debug vtable")
        print(f"{slot:#x} -> {function:#x}")
    require(rel[0x648B990] == 0x434C18, "path relocation")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63F0A50, 2) == 0x64EE178, "PLT stub")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    syms = node.get_section(table["sh_link"])
    require([syms.get_symbol(x["r_info_sym"]).name for x in table.iter_relocations()
             if x["r_offset"] == 0x64EE178 and x["r_info_type"] == 7 and x["r_addend"] == 0]
            == ["_Unwind_Resume"], "jump slot")
    target = read(node, START, END-START, ".text")
    check_fields(target)
    return target


def build(node):
    obj = ELFFile(io.BytesIO(r.build_object()))
    fn, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
           if s["st_info"]["type"] == "STT_FUNC" and "Exchange19dexreg_pdi_dispatch" in s.name]
    section = obj.get_section(fn["st_shndx"])
    body = section.data()
    require(fn["st_value"] == 0 and fn["st_size"] == len(body) == END-START, "symbol extent")
    rows = []
    for off, kind, add, symbol, ref, value in lib.relocations(obj, section):
        name, expected, va = PINS[off]
        require(name in symbol and kind == expected and value == 0 and add == -4
                and body[off:off+4] == bytes(4), "source RELA")
        if off == 0x8F:
            require(ref.data() == read(node, va, 43, ".rodata"), "unwrap message")
        elif off == 0x96:
            drop, fmt = lib.relocations(obj, ref)
            require(drop[:3] == (0, 1, 0) and drop[3] == rows[0][1] and fmt[:3] == (24, 1, 0)
                    and "main..L1Err$u20$as$u20$core..fmt..Debug$GT$3fmt" in fmt[3]
                    and len(ref.data()) == 32 and ref.data()[8:24] == read(node, va+8, 16, ".data.rel.ro")
                    == struct.pack("<QQ", 112, 16), "Debug vtable")
        elif off == 0x9D:
            path, = lib.relocations(obj, ref)
            require(path[:2] == (0, 1) and path[3].startswith(".rodata")
                    and path[4].data()[path[2]:path[2]+37] == read(node, 0x434C18, 37, ".rodata")
                    == b"l1/src/dex_registry/clearinghouses.rs" and ref.data()[8:]
                    == read(node, va+8, 16, ".data.rel.ro") == struct.pack("<QII", 37, 11, 29), "Location")
        rows.append((dict(offset=off, type=kind, width=4, addend=add), symbol))
    require([row["offset"] for row, _ in rows] == list(PINS), "operand set")
    return fn.name, body, rows


def main():
    data = r.BINARY_PATH.read_bytes()
    require(lib.digest(data) == r.EXPECTED_BINARY_SHA256, "digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "rustc")
    print(HERE.name, lib.digest(data), version, "pyelftools", elftools.__version__)
    node = ELFFile(io.BytesIO(data))
    fdes = lib.load_fde_map()
    target = check_target(node, fdes)
    name, body, rows = build(node)
    require((name, body, rows) == build(node), "clean build drift")
    doc = json.loads(r.RECORDS_PATH.read_bytes())
    rec, = doc["records"]
    require(body == r.BODIES_PATH.read_bytes() and rec["relocations"] == [x[0] for x in rows], "evidence")
    r.verify_records(doc, body, data, fdes)
    print("Two clean Cargo builds agree", name, lib.digest(body), r.bp.compare(body, target, rec["relocations"]))
    for row, symbol in rows:
        off = row["offset"]
        print(f"+{off:#x} {symbol} -> {PINS[off][2]:#x}")
        bad = bytearray(target)
        bad[off] ^= 1
        require(r.bp.compare(body, bad, rec["relocations"])["relocation_qualified"], "mask control")
        try:
            check_fields(bad)
        except ValueError:
            continue
        raise ValueError("redirect accepted")
    reg = r.bp.load_registry(lib.ROOT)
    w, = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] < END and START < w["end"]]
    base = HERE.relative_to(lib.ROOT).as_posix()
    require(w["id"] == rec["id"] and (w["start"], w["end"]) == (START, END)
            and w["component"] == "dex-registry" and w["source"]["path"] == f"{base}/bodies.bin"
            and w["source"]["offset"] == 0 and w["source"]["body_sha256"] == lib.digest(body)
            and w["target_body_sha256"] == lib.digest(target)
            and w["relocations"] == dict(path=f"{base}/records.json", pointer=["records", 0, "relocations"])
            and all(reg["evidence_sha256"][f"{base}/{p.name}"] == lib.digest(p.read_bytes())
                    for p in (r.BODIES_PATH, r.RECORDS_PATH)), "registry")
    print("Unique interval, nine masked redirects rejected,",
          r.run_negative_controls(doc, body, data, fdes), "original controls passed")


if __name__ == "__main__":
    main()
