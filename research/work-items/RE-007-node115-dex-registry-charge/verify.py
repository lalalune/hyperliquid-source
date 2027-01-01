#!/usr/bin/env python3
"""Verify the unlinked reserve-weight caller against Linux x86-64 node #115."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-007-node115-dex-registry-vote-event"))
from rebuild import BINARY_PATH, EXPECTED_BINARY_SHA256, load_fde_map
import byte_progress as bp

START, END = 0x2C69B70, 0x2C69D35
ID = "node115-fp-dexreg-reserve-weight-2c69b70"
FLAGS = "-C save-temps --remap-path-prefix=src=l1/src/dex_registry"
ACCESS = "drop_in_place$LT$support..L1Error$LT$alloc..vec..Vec"
ERROR = "drop_in_place$LT$support..L1Error$GT$"
# Operand offset, Rust symbol fragment, relocation type, linked VA, GOT pointee.
PINS = {
    0x44: (ACCESS, 4, 0x44E0810, None),
    0x72: ("dexreg_charge6lookup", 4, 0x2B6E750, None),
    0x8F: (ERROR, 4, 0x2C94F00, None),
    0xB6: (ERROR, 4, 0x2C94F00, None),
    0xE5: ("support7balance", 9, 0x64E5078, 0x446BDD0),
    0xFB: (ERROR, 4, 0x2C94F00, None),
    0x123: ("support5debit", 9, 0x64E7170, 0x447DB40),
    0x13B: ("support4post", 9, 0x64E7918, 0x4479590),
    0x186: (".rodata", 2, 0x7D3212, None),
    0x18D: (".data.rel.ro", 2, 0x648C5F8, None),
    0x194: (".data.rel.ro", 2, 0x648B9A8, None),
    0x1A4: ("13unwrap_failed", 9, 0x64DF6A0, 0x1680C30),
    0x1B3: (ACCESS, 4, 0x44E0810, None),
    0x1BB: ("_Unwind_Resume", 4, 0x63F0A50, None),
    0x1C1: ("16panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, va, length, name):
    section = elf.get_section_by_name(name)
    off = va - section["sh_addr"]
    require(0 <= off <= section["sh_size"] - length, (name, hex(va)))
    elf.stream.seek(section["sh_offset"] + off)
    return elf.stream.read(length)


def destination(data, va, offset):
    return va + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def check_fields(body):
    for off, (_, _, target, _) in PINS.items():
        require(destination(body, START, off) == target, f"wrong destination at +{off:#x}")


def check_arm(dispatch, switch, table, entry, arm, code, call, handler):
    # Both switches subtract 0x86, select a fallback on borrow, then jump
    # through a signed i32 offset relative to the table base.
    require(dispatch[:18] == bytes.fromhex("482d86000000 b914000000 480f43c8 488d05")
            and destination(dispatch, switch, 18) == table
            and dispatch[22:] == bytes.fromhex("48630c88 4801c1 ffe1"), "dispatch")
    require(table + struct.unpack("<i", entry)[0] == arm, "arm 66 landing")
    insns = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, arm))
    require(insns and all(i.mnemonic in ("add", "mov", "movups", "movaps", "lea")
                          for i in insns[:-1]), "nonlinear arm")
    require(insns[-1].address == call and insns[-1].mnemonic == "call"
            and code[-5] == 0xE8 and destination(code, arm, call - arm + 1) == handler,
            "handler call")


def check_routes(node, fdes):
    for router, switch, table, arm, site, handler in [
        (0x2BDA7C0, 0x2BDA82D, 0x609F00, 0x2BDA949, 0x2BDA959, 0x2C0B5A0),
        (0x2BDBAA0, 0x2BDBB10, 0x60A360, 0x2BDBC89, 0x2BDBCAC, 0x285E2D0),
    ]:
        require(router <= switch < arm < site and site + 5 <= fdes[router]
                and handler in fdes, "router bounds")
        fields = [read(node, switch, 31, ".text"), switch, table,
                  read(node, table + 4 * 66, 4, ".rodata"), arm,
                  read(node, arm, site + 5 - arm, ".text"), site, handler]
        check_arm(*fields)
        print(f"router {router:#x} table {table:#x}[66] {fields[3].hex()} -> {arm:#x}"
              f" call {site:#x} -> {handler:#x}")
        for index, offset in [(0, 18), (3, 0), (5, -4)]:
            bad = fields.copy()
            bad[index] = bytearray(fields[index])
            bad[index][offset] ^= 1
            try:
                check_arm(*bad)
            except ValueError:
                continue
            raise ValueError("redirected arm accepted")
    print("Rejected six router changes (table base, signed entry, handler call)")


def target_checks(node, fdes):
    require(fdes[START] == END, "wrong FDE")
    check_routes(node, fdes)
    for caller, site in [(0x285E2D0, 0x285E2FA), (0x2C0B5A0, 0x2C0B8DD)]:
        call = read(node, site, 5, ".text")
        require(caller <= site < fdes[caller] - 4 and call[0] == 0xE8
                and destination(call, site, 1) == START, "caller")
        print(f"caller {caller:#x} site {site:#x} {call.hex()} -> {START:#x}")

    relative = {r["r_offset"]: r["r_addend"] for r in
                node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    for _, kind, va, callee in PINS.values():
        if kind == 9:
            read(node, va, 8, ".got")
            require(va % 8 == 0 and relative[va] == callee and callee in fdes, "GOT")
        elif kind == 4 and va != 0x63F0A50:
            require(va in fdes, "direct callee")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63F0A50, 2) == 0x64EE178, "PLT")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    symbols = node.get_section(table["sh_link"])
    require([symbols.get_symbol(r["r_info_sym"]).name for r in table.iter_relocations()
             if r["r_offset"] == 0x64EE178 and r["r_info_type"] == 7] == ["_Unwind_Resume"], "jump slot")
    require(relative[0x648C5F8] == 0x44E0810 and relative[0x648C610] == 0x46EF6D0
            and 0x46EF6D0 in fdes and relative[0x648B9A8] == 0x434C18, "Debug/Location")
    body = read(node, START, END - START, ".text")
    check_fields(body)
    return body


def relocations(obj, section):
    table = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        symbol = symbols.get_symbol(r["r_info_sym"])
        index = symbol["st_shndx"]
        target = obj.get_section(index) if isinstance(index, int) else None
        require(symbol["st_value"] == 0, "nonzero symbol offset")
        yield (r["r_offset"], r["r_info_type"], r["r_addend"],
               symbol.name or target.name, target)


def data_checks(obj, node, off, section):
    data = section.data()
    va = PINS[off][2]
    if off == 0x186:
        require(len(data) == 43 and data == read(node, va, 43, ".rodata"), "unwrap literal")
    elif off == 0x18D:
        drop, fmt = relocations(obj, section)
        require(drop[:3] == (0, 1, 0) and ACCESS in drop[3] and fmt[:3] == (24, 1, 0)
                and "Debug" in fmt[3] and "3fmt" in fmt[3], "Debug entries")
        require(len(data) == 32 and data[8:24] == read(node, va + 8, 16, ".data.rel.ro")
                == struct.pack("<QQ", 112, 16), "vtable size/alignment")
    else:
        path, = relocations(obj, section)
        require(path[:2] == (0, 1) and len(data) == 24 and data[8:] ==
                read(node, va + 8, 16, ".data.rel.ro") == struct.pack("<QII", 37, 17, 33), "Location")
        require(path[4].data()[path[2]:path[2]+37] == read(node, 0x434C18, 37, ".rodata")
                == b"l1/src/dex_registry/clearinghouses.rs", "Location path")


def extract(obj, func, node, target):
    section = obj.get_section(func["st_shndx"])
    body = section.data()
    require(func["st_value"] == 0 and func["st_size"] == len(body) == END - START, "extent")
    rows = []
    for off, kind, add, symbol, ref in relocations(obj, section):
        fragment, expected_kind, va, pointee = PINS[off]
        require(fragment in symbol and kind == expected_kind and add == -4, (off, symbol))
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == 2:
            data_checks(obj, node, off, ref)
        rows.append(dict(offset=off, width=4, type=kind, addend=add, symbol=symbol,
                         destination=hex(va), got_pointee=hex(pointee) if pointee else None))
    require([r["offset"] for r in rows] == list(PINS), "missing or extra fields")
    result = bp.compare(body, target, rows)
    require(result["relocation_qualified"], result)
    return body, dict(symbol=func.name, relocations=rows, comparison=result,
                      target_body_sha256=digest(target), source_body_sha256=digest(body))


def build(node, target):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                       cwd=HERE / "probe", env=dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=tmp),
                       check=True)
        results = []
        for path in (Path(tmp) / "release/deps").glob("dexreg_charge-*.rcgu.o"):
            data = path.read_bytes()
            if data.startswith(b"\x7fELF"):
                obj = ELFFile(io.BytesIO(data))
                for func in obj.get_section_by_name(".symtab").iter_symbols():
                    if "dexreg_charge6charge17h" in func.name and func["st_info"]["type"] == "STT_FUNC":
                        results.append(extract(obj, func, node, target))
        only, = results
        return only


def controls(body, target, rows):
    for off in PINS:
        bad = bytearray(target)
        bad[off] ^= 1
        require(bp.compare(body, bad, rows)["relocation_qualified"], "control not masked")
        try:
            check_fields(bad)
        except ValueError:
            continue
        raise ValueError("masked change accepted")
    for off in range(len(body)):
        if not any(start <= off < start + 4 for start in PINS):
            bad = bytearray(body)
            bad[off] ^= 1
            require(not bp.compare(bad, target, rows)["relocation_qualified"], "opcode change")
    print("Rejected 15 masked destination changes and 393 unmasked byte changes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true", help="emit evidence before registration")
    args = parser.parse_args()
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(compiler.startswith("rustc 1.95.0 "), compiler)
    data = BINARY_PATH.read_bytes()
    require(digest(data) == EXPECTED_BINARY_SHA256, "target digest")
    print(HERE.name, digest(data), compiler, "pyelftools", elftools.__version__, "capstone", capstone.__version__)
    node = ELFFile(io.BytesIO(data))
    target = target_checks(node, load_fde_map())
    (ROOT / "work").mkdir(exist_ok=True)
    body, result = build(node, target)
    require((body, result) == build(node, target), "clean builds differ")
    print("Two clean builds agree", digest(body), result["comparison"])
    controls(body, target, result["relocations"])
    result.update(target_sha256=digest(data), start=START, end=END, compiler=compiler, flags=FLAGS, id=ID)
    records = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    registry = bp.load_registry(ROOT)
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < END and START < w["end"]]
    require(len(overlaps) == int(not args.prepare), "unexpected overlap")
    files = {"records.json": records, "body.bin": body}
    base = HERE.relative_to(ROOT).as_posix()
    if args.prepare:
        for name, value in files.items():
            (HERE / name).write_bytes(value)
        print("No prior overlap")
        return
    for name, value in files.items():
        require((HERE / name).read_bytes() == value
                and registry["evidence_sha256"][f"{base}/{name}"] == digest(value), name)
    w, = overlaps
    require((w["id"], w["start"], w["end"], w["component"]) == (ID, START, END, "dex-registry")
            and w["source"]["path"] == f"{base}/body.bin" and w["source"]["offset"] == 0
            and w["source"]["body_sha256"] == digest(body) and w["target_body_sha256"] == digest(target)
            and w["relocations"] == dict(path=f"{base}/records.json", pointer=["relocations"]), "registry")
    print("PASS one exact registry interval, all 15 RELA destinations bound")


if __name__ == "__main__":
    main()
