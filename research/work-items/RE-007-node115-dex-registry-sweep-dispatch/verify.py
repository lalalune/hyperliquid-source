#!/usr/bin/env python3
"""Check tags 124/126, their two lower St sweep bodies and every RELA edge."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = "RE-007-node115-dex-registry-"
spec = importlib.util.spec_from_file_location("limits", HERE.parent / (BASE + "limits") / "verify.py")
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
read, require, dest = lib.read, lib.require, lib.destination
ROOT = lib.ROOT
CALLER, TABLE = 0x28CD7A0, 0x5FC024
OK, ERR = 0x28D5E01, 0x28D6CE7
ITEMS, POOL = 0x2BF9660, 0x2BF8AE0
# tag, nested dispatch VA, table VA, four branch targets, state byte, state word
DISPATCH = {
    ITEMS: (126, 0x28CDA1D, 0x5FC1EC, (0x28CDA31, 0x28D23C3, 0x28D2389, 0x28D239F), 0xA71, 0xA60),
    POOL: (124, 0x28D071A, 0x5FC1FC, (0x28D072E, 0x28D33FE, 0x28D3387, 0x28D339D), 0x39FD, 0x39D0),
}
# Object symbol fragment, ELF kind, node VA, optional GOT pointee.
MALLOC = ("_rjem_malloc", 9, 0x64DF480, 0x6355830)
FREE = ("_rjem_sdallocx", 9, 0x64DF4A0, 0x635DE30)
ALLOC_ERR = ("7raw_vec12handle_error", 9, 0x64DF498, 0x141E264)
UNWRAP = ("6result13unwrap_failed", 9, 0x64DF6A0, 0x1680C30)
PANIC = ("16panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB)
RESUME = ("_Unwind_Resume", 4, 0x63F0A50, None)
DROP = ("drop_in_place$LT$support..L1Error$GT$", 4, 0x42320D0, None)
MSG = (".rodata.", 2, 0x7C95FA, None)
DEBUG = (".data.rel.ro.", 2, 0x6484140, None)
LOCATION = (".data.rel.ro.", 2, 0x6483E20, None)
PINS = {
    ITEMS: {
        0x38: MALLOC, 0x14B: DROP,
        0x19C: ("dexreg_pdi_sweep4fill17h", 4, 0x23FD480, None),
        0x1D2: ("dexreg_pdi_sweep5apply17h", 4, 0x2419810, None),
        0x1F9: FREE, 0x219: MSG, 0x220: DEBUG, 0x227: LOCATION, 0x237: UNWRAP,
        0x247: ALLOC_ERR, 0x254: DROP, 0x25C: PANIC, 0x273: FREE, 0x27B: RESUME,
        0x288: ("Vec$LT$dexreg_pdi_sweep..Ev$GT$", 4, 0x2C86C40, None),
        0x29A: FREE, 0x2A2: RESUME, 0x2A8: PANIC,
    },
    POOL: {
        0x39: MALLOC, 0x113: DROP,
        0x14D: ("dexreg_pdi_sweep_pool8fill_sub17h", 4, 0x2D2EC90, None),
        0x16F: ("dexreg_pdi_sweep_pool5apply17h", 4, 0x2419810, None),
        0x18C: FREE,
        0x1BB: ("dexreg_pdi_sweep_pool9fill_pool17h", 4, 0x2D2E980, None),
        0x1DC: ("dexreg_pdi_sweep_pool6apply217h", 4, 0x241A3C0, None),
        0x1FC: MSG, 0x203: DEBUG, 0x20A: LOCATION, 0x21A: UNWRAP, 0x22B: ALLOC_ERR,
        0x238: ("Vec$LT$dexreg_pdi_sweep_pool..Ev2$GT$", 4, 0x2C8A810, None),
        0x247: DROP, 0x24F: PANIC,
        0x25E: ("Vec$LT$dexreg_pdi_sweep_pool..Ev$GT$", 4, 0x2C86C40, None),
        0x266: PANIC, 0x278: FREE, 0x280: RESUME,
    },
}


def check_dispatch(node, fdes):
    def code(va, size):
        require(CALLER <= va and va + size <= fdes[CALLER], "caller FDE")
        return read(node, va, size, ".text")

    def entry(table, index):
        return table + struct.unpack("<i", read(node, table + 4 * index, 4, ".rodata"))[0]

    head = code(0x28CD7B1, 46)
    require(head[:33] == bytes.fromhex("4989d44989f74c8b364c89f04883e814b94d000000480f43c848897c2408488d05")
            and dest(head, 0x28CD7B1, 33) == TABLE and head[37:] == bytes.fromhex("48630c884801c1ffe1"),
            "outer selector")
    require(code(OK, 14) == bytes.fromhex("488b6c240866c74500a2014889e8"), "success tag")
    err = code(ERR, 20)
    require(err[:16] == bytes.fromhex("488b6c240866c74500540148894508e9")
            and dest(err, ERR, 16) == OK + 11, "error payload")
    print(f"caller {CALLER:#x}..{fdes[CALLER]:#x}", head.hex(), code(OK, 14).hex(), err.hex())
    for start, (tag, branch, table, arms, flag, word) in DISPATCH.items():
        switch = code(branch, 20)
        require(entry(TABLE, tag - 20) == branch and switch[:7] == bytes.fromhex("498b4708488d0d")
                and dest(switch, branch, 7) == table and switch[11:] == bytes.fromhex("486304814801c8ffe0"),
                "nested selector")
        print(f"tag {tag} -> {branch:#x} table {table:#x}", switch.hex())
        for index, va in enumerate(arms):
            require(entry(table, index) == va, "wrong arm")
            arm = code(va, (14, 14, 22, 36)[index])
            if index < 3:
                require(arm[:9] == bytes.fromhex("41c68424") + struct.pack("<IB", flag, index == 0),
                        "flag store")
                if index == 2:
                    require(arm[9:13] == bytes.fromhex("4c89e7e8") and dest(arm, va, 13) == start,
                            "sweep call")
                    print(f"call {va+12:#x} -> {start:#x}")
            else:
                require(arm[:19] == bytes.fromhex("498b471048b9") + struct.pack("<Q", (2**64-1)//20)
                        + bytes.fromhex("4839c80f83") and dest(arm, va, 19) == ERR and
                        arm[23:31] == bytes.fromhex("49898424") + struct.pack("<I", word), "guard/store")
            require(arm[-5] == 0xE9 and dest(arm, va, len(arm)-4) == OK, "join")
            print(f"  {index} @ {va:#x}", arm.hex())


def check_links(node, fdes):
    relative = {r["r_offset"]: r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    for pins in PINS.values():
        for name, kind, va, callee in pins.values():
            if kind == 9:
                read(node, va, 8, ".got")
                require(relative[va] == callee and callee in fdes, name)
            elif kind == 4 and name != "_Unwind_Resume":
                require(va in fdes, name)
    require(relative[0x6483E20] == 0x433BB6 and relative[0x6484140] == DROP[2]
            and relative[0x6484158] == 0x46EF6D0 and 0x46EF6D0 in fdes, "Location / vtable links")
    stub = read(node, RESUME[2], 6, ".plt")
    require(stub[:2] == b"\xff\x25" and dest(stub, RESUME[2], 2) == 0x64EE178, "PLT stub")
    read(node, 0x64EE178, 8, ".got.plt")
    plt = node.get_section_by_name(".rela.plt")
    symbols = node.get_section(plt["sh_link"])
    require([symbols.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
             if r["r_offset"] == 0x64EE178 and r["r_info_type"] == 7 and r["r_addend"] == 0]
            == ["_Unwind_Resume"], "jump slot")


def check_data(node, obj, pin, ref):
    data = ref.data()
    if pin == MSG:
        require(data == read(node, pin[2], 43, ".rodata"), "unwrap message")
    elif pin == LOCATION:
        path, = lib.relocations(obj, ref)
        require(path[:3] == (0, 1, 0) and path[3].startswith(".rodata")
                and path[4].data()[:31] == read(node, 0x433BB6, 31, ".rodata")
                == b"l1/src/dex_registry/perp_dex.rs" and data[8:] ==
                read(node, pin[2]+8, 16, ".data.rel.ro") == struct.pack("<QII", 31, 34, 33), "Location")
    else:
        drop, fmt = lib.relocations(obj, ref)
        require(pin == DEBUG and drop[:3] == (0, 1, 0) and DROP[0] in drop[3]
                and fmt[:3] == (24, 1, 0) and "support..L1Error$u20$as$u20$core..fmt..Debug$GT$3fmt" in fmt[3]
                and len(data) == 32 and data[8:24] == read(node, pin[2]+8, 16, ".data.rel.ro")
                == struct.pack("<QQ", 112, 16), "Debug vtable")


def packet(start):
    return HERE.parent / (BASE + ("pdi-sweep" if start == ITEMS else "pdi-sweep-pool"))


def build(node):
    results = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_BUILD_JOBS="8", RUSTFLAGS=lib.FLAGS)
        for start, pins in PINS.items():
            probe = packet(start) / "probe"
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                           cwd=probe, env=env, check=True)
            crate = "dexreg_pdi_sweep" + ("_pool" if start == POOL else "")
            matches = []
            for file in Path(tmp, "release/deps").glob(crate + "-*.rcgu.o"):
                blob = file.read_bytes()
                if not blob.startswith(b"\x7fELF"):
                    continue
                obj = ELFFile(io.BytesIO(blob))
                for fn in obj.get_section_by_name(".symtab").iter_symbols():
                    if fn["st_info"]["type"] != "STT_FUNC" or "dexreg_sweep" not in fn.name:
                        continue
                    section = obj.get_section(fn["st_shndx"])
                    body = section.data()
                    # Select St by the clearinghouse length load displacement, never by target bytes.
                    if struct.pack("<I", 0x7D0) in body[:48]:
                        matches.append((obj, fn, section, body))
            (obj, fn, section, body), = matches
            require(fn["st_value"] == 0 and fn["st_size"] == len(body), "symbol extent")
            rows = []
            for off, kind, add, symbol, ref, value in lib.relocations(obj, section):
                pin = pins[off]
                require(pin[0] in symbol and kind == pin[1] and value == 0 and add == -4
                        and body[off:off+4] == bytes(4), "source RELA")
                if kind == 2:
                    check_data(node, obj, pin, ref)
                rows.append((dict(offset=off, type=kind, width=4, addend=add), symbol))
            require([row["offset"] for row, _ in rows] == list(pins), "operand set")
            results[start] = (fn.name, body, rows)
    return results


def check_fields(start, target):
    for off, (_, _, va, _) in PINS[start].items():
        require(dest(target, start, off) == va, f"redirect at {start+off:#x}")


def check_registry(registry, start, end, body, target, rels):
    base = packet(start).relative_to(ROOT).as_posix()
    rec = json.loads((packet(start) / "records.json").read_bytes())["records"][0]
    window, = [w for w in registry["windows"] if w["target"] == "node115"
               and w["start"] < end and start < w["end"]]
    require(window["id"] == rec["id"] and window["component"] == "dex-registry"
            and (window["start"], window["end"]) == (rec["start"], rec["end"]) == (start, end)
            and window["source"]["path"] == f"{base}/bodies.bin" and window["source"]["offset"] == 0
            and window["relocations"] == dict(path=f"{base}/records.json", pointer=["records", 0, "relocations"])
            and window["target_body_sha256"] == lib.digest(target)
            and window["source"]["body_sha256"] == lib.digest(body)
            and body == (packet(start) / "bodies.bin").read_bytes()[:len(body)]
            and rels == rec["relocations"], "registry")
    for name in ("bodies.bin", "records.json"):
        require(registry["evidence_sha256"][f"{base}/{name}"] ==
                lib.digest((packet(start) / name).read_bytes()), name)


def main():
    data = lib.BINARY_PATH.read_bytes()
    require(lib.digest(data) == lib.EXPECTED_BINARY_SHA256, "target")
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "compiler")
    print(HERE.name, lib.digest(data), version, "pyelftools", elftools.__version__, lib.FLAGS)
    stream = io.BytesIO(data)
    node = ELFFile(stream)
    fdes = lib.load_fde_map()
    check_dispatch(node, fdes)
    check_links(node, fdes)
    (ROOT / "work").mkdir(exist_ok=True)
    first = build(node)
    require(first == build(node), "clean build drift")
    registry = lib.bp.load_registry(ROOT)
    for start, (symbol, body, rows) in first.items():
        end = fdes[start]
        require(end == start + len(body), "FDE extent")
        target = read(node, start, len(body), ".text")
        rels = [row for row, _ in rows]
        check_registry(registry, start, end, body, target, rels)
        comparison = lib.bp.compare(body, target, rels)
        require(comparison["relocation_qualified"], "body mismatch")
        check_fields(start, target)
        print(f"{start:#x}..{end:#x}", symbol, lib.digest(body), lib.digest(target), comparison)
        for row, name in rows:
            off = row["offset"]
            _, kind, va, callee = PINS[start][off]
            print(f"  +{off:#x} type {kind} {name} -> {va:#x}" + (f" -> {callee:#x}" if callee else ""))
            bad = bytearray(target)
            bad[off] ^= 1
            require(lib.bp.compare(body, bad, rels)["relocation_qualified"], "mask control")
            try:
                check_fields(start, bad)
            except ValueError:
                continue
            raise ValueError("redirect accepted")
        require(not lib.bp.compare(body, bytes([target[0]^1])+target[1:], rels)["relocation_qualified"],
                "opcode corruption")
        print("Unique interval. Rejected", len(rows), "masked redirects and one opcode change.")
    print("Both clean builds agree.")


if __name__ == "__main__":
    main()
