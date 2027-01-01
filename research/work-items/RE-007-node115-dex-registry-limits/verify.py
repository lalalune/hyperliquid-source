#!/usr/bin/env python3
"""Verify the unlinked clearinghouse limit check against Linux x86-64 node #115."""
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

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-007-node115-dex-registry-vote-event"))
from rebuild import BINARY_PATH, EXPECTED_BINARY_SHA256, load_fde_map
import byte_progress as bp

START, END = 0x2C03530, 0x2C0379E
ID = "node115-fp-dexreg-limits-2c03530"
FLAGS = "-C save-temps --remap-path-prefix=src=l1/src/dex_registry"
ACCESS = "drop_in_place$LT$support..L1Error$LT$alloc..vec..Vec"
DEFAULT = "dexreg_limits7DEFAULT"
PINS = {
    0x5E: (ACCESS, 4, 0x44E0810, None),
    0xAD: ("dexreg_limits6lookup", 4, 0x4716BE0, None),
    0xB3: (DEFAULT, 2, 0x64FDAF8, None),
    0xC5: (DEFAULT, 2, 0x64FDA80, None),
    0xD9: ("support9shortfall", 9, 0x64E7A70, 0x3BEBD70),
    0xF4: (".LCPI", 2, 0x451210, None),
    0xFC: (".LCPI", 2, 0x450170, None),
    0x110: (".LCPI", 2, 0x4599A0, None),
    0x160: (".LCPI", 2, 0x451210, None),
    0x168: (".LCPI", 2, 0x450170, None),
    0x17C: (".LCPI", 2, 0x4599A0, None),
    0x18C: (".LCPI", 2, 0x4599A0, None),
    0x1E0: (DEFAULT, 2, 0x64FDA80, None),
    0x1F6: (DEFAULT, 2, 0x64FDAF8, None),
    0x1FD: (".data.rel.ro", 2, 0x648C498, None),
    0x204: (".data.rel.ro", 2, 0x648C4C0, None),
    0x218: ("4Once4call", 9, 0x64DF9F0, 0x5C87D50),
    0x22F: (".rodata", 2, 0x7D3212, None),
    0x236: (".data.rel.ro", 2, 0x648C5F8, None),
    0x23D: (".data.rel.ro", 2, 0x648B990, None),
    0x24D: ("13unwrap_failed", 9, 0x64DF6A0, 0x1680C30),
    0x25C: (ACCESS, 4, 0x44E0810, None),
    0x264: ("_Unwind_Resume", 4, 0x63F0A50, None),
    0x26A: ("16panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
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


def check_scaling(code, tail):
    # The high half of (n >> 2) * magic, followed by another shift.
    magic, inverse, cutoff = (struct.unpack_from("<Q", code, site - 0x2C350F5 + 2)[0]
                              for site in (0x2C350FC, 0x2C3510C, 0x2C3511E))
    modulus = 1 << 64
    require(0 <= 25 * magic - (1 << 66) <= 16, "quotient multiplier")
    require((25 * inverse) % modulus == 1 and cutoff == (modulus - 1) // 100 + 1,
            "multiple-of-100 guard")
    require(code[:7].hex() == "4c89e048c1e802" and tail[:4].hex() == "49c1ed02", "shifts")
    for n in list(range(201)) + list(range(modulus - 201, modulus)):
        product = n * inverse % modulus
        rotated = (product >> 2) | ((product & 3) << 62)
        require(((n >> 2) * magic >> 66) == n // 100 and (rotated < cutoff) == (n % 100 == 0),
                "boundary grid")


def check_submit(node, fdes, relative):
    require(fdes[0x2C343B0] == 0x2C36328, "submit extent")
    early = read(node, 0x2C350F5, 0x2C351EE - 0x2C350F5, ".text")
    late = read(node, 0x2C35254, 0x2C35380 - 0x2C35254, ".text")
    require(digest(early) == "4fb4839b0cc8b1202c872bc6e05b056671458fc4e5c272879ec0a9a287ecb9a3"
            and digest(late) == "f7a8975f2156fd35af4cfbd33fed81b21f96dec232f0ce00a51c46bfff863738",
            "submit guards")
    tail = late[0x2C3530B - 0x2C35254:]
    check_scaling(early, tail)
    for site in (0x2C350FE, 0x2C3510E, 0x2C35120, 0x2C350FB, 0x2C3530E):
        left, right = bytearray(early), bytearray(tail)
        if site < 0x2C351EE:
            left[site - 0x2C350F5] ^= 1
        else:
            right[site - 0x2C3530B] ^= 1
        try:
            check_scaling(left, right)
        except ValueError:
            continue
        raise ValueError(f"bad scaling accepted at {site:#x}")
    print("Submit 0x2c343b0 quotient and divisibility: 402 boundaries, five corruptions rejected")
    for site, slot, callee in [(0x2C35269, 0x64E5AA8, 0x446B2F0),
                               (0x2C352B4, 0x64E5AA8, 0x446B2F0),
                               (0x2C352F4, 0x64E7B70, 0x421A680)]:
        call = read(node, site, 6, ".text")
        read(node, slot, 8, ".got")
        require(call[:2] == b"\xff\x15" and destination(call, site, 2) == slot
                and relative[slot] == callee and callee in fdes, "submit GOT")
        print(f"submit {site:#x} -> {slot:#x} -> {callee:#x}")
    require(early[0x2C351B7 - 0x2C350F5] == 0xE8 and
            destination(early, 0x2C350F5, 0x2C351B8 - 0x2C350F5) == 0x44E0810, "submit drop")


def target_checks(node, fdes):
    require(fdes[START] == END, "wrong FDE")
    caller, site = 0x2C343B0, 0x2C3536B
    call = read(node, site, 15, ".text")
    require(caller <= site and site + len(call) <= fdes[caller]
            and call[0] == 0xE8 and destination(call, site, 1) == START
            and call[5:] == bytes.fromhex("6681bc2490010000a201"), "caller and Ok tag")
    print(f"caller {caller:#x} site {site:#x} {call.hex()} -> {START:#x}")

    relative = {r["r_offset"]: r["r_addend"] for r in
                node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    check_submit(node, fdes, relative)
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
    for slot, function in [(0x648C5F8, 0x44E0810), (0x648C610, 0x46EF6D0),
                           (0x648C4B0, 0x44DD1B0), (0x648C4B8, 0x44DB370),
                           (0x64FDA80, 0x44E9F40)]:
        require(relative[slot] == function and function in fdes, "data function")
    require(relative[0x648B990] == 0x434C18 and relative[0x648C4C0] == 0x44E31F
            and 0x648C498 not in relative, "Locations / null drop")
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
        require(symbol["st_value"] == 0 or symbol.name.startswith(".LCPI"), "nonzero symbol offset")
        yield (r["r_offset"], r["r_info_type"], r["r_addend"],
               symbol.name or target.name, target, symbol["st_value"])


def data_checks(obj, node, off, section, value):
    data = section.data()
    fragment, _, va, _ = PINS[off]
    if fragment == ".LCPI":
        size = 8 if va == 0x4599A0 else 16
        require(section.name.startswith(".rodata") and data[value:value+size] ==
                read(node, va, size, ".rodata"), "floating constant")
    elif fragment == DEFAULT:
        init, = relocations(obj, section)
        require(init[:3] == (0, 1, 0) and "FnOnce9call_once" in init[3]
                and data == read(node, 0x64FDA80, 128, ".data")
                == bytes(120) + struct.pack("<Q", 3), "LazyLock")
    elif off == 0x1FD:
        shim, force = relocations(obj, section)
        require(shim[:3] == (24, 1, 0) and "vtable.shim" in shim[3]
                and force[:3] == (32, 1, 0) and "call_once_force" in force[3]
                and len(data) == 40 and data[:24] == read(node, va, 24, ".data.rel.ro")
                == struct.pack("<QQQ", 0, 8, 8), "Once vtable")
    elif off == 0x22F:
        require(len(data) == 43 and data == read(node, va, 43, ".rodata"), "unwrap literal")
    elif off == 0x236:
        drop, fmt = relocations(obj, section)
        require(drop[:3] == (0, 1, 0) and ACCESS in drop[3] and fmt[:3] == (24, 1, 0)
                and "Debug" in fmt[3] and "3fmt" in fmt[3], "Debug entries")
        require(len(data) == 32 and data[8:24] == read(node, va + 8, 16, ".data.rel.ro")
                == struct.pack("<QQ", 112, 16), "vtable size/alignment")
    else:
        address, size, line, col = {0x204: (0x44E31F, 76, 219, 20),
                                    0x23D: (0x434C18, 37, 11, 29)}[off]
        path, = relocations(obj, section)
        require(path[:2] == (0, 1) and len(data) == 24 and data[8:] ==
                read(node, va + 8, 16, ".data.rel.ro") == struct.pack("<QII", size, line, col),
                "Location")
        require(path[4].data()[path[2]:path[2]+size] == read(node, address, size, ".rodata"),
                "Location path")


def extract(obj, func, node, target):
    section = obj.get_section(func["st_shndx"])
    body = section.data()
    require(func["st_value"] == 0 and func["st_size"] == len(body) == END - START, "extent")
    rows = []
    for off, kind, add, symbol, ref, value in relocations(obj, section):
        fragment, expected_kind, va, pointee = PINS[off]
        require(fragment in symbol and kind == expected_kind and add == (116 if va == 0x64FDAF8 else -4), (off, symbol))
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == 2:
            data_checks(obj, node, off, ref, value)
        rows.append(dict(offset=off, width=4, type=kind, addend=add, symbol=symbol, symbol_offset=value,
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
        for path in (Path(tmp) / "release/deps").glob("dexreg_limits-*.rcgu.o"):
            data = path.read_bytes()
            if data.startswith(b"\x7fELF"):
                obj = ELFFile(io.BytesIO(data))
                for func in obj.get_section_by_name(".symtab").iter_symbols():
                    if "dexreg_limits5check17h" in func.name and func["st_info"]["type"] == "STT_FUNC":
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
    print("Rejected 24 masked destination changes and 526 unmasked byte changes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true", help="emit evidence before registration")
    args = parser.parse_args()
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(compiler.startswith("rustc 1.95.0 "), compiler)
    data = BINARY_PATH.read_bytes()
    require(digest(data) == EXPECTED_BINARY_SHA256, "target digest")
    print(HERE.name, digest(data), compiler, "pyelftools", elftools.__version__)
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
    print("PASS one exact registry interval, all 24 RELA destinations bound")


if __name__ == "__main__":
    main()
