#!/usr/bin/env python3
"""Audit the lower register FDE from two independent offline Cargo outputs."""
import argparse
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "register_audit_helpers", HERE.parent / "RE-007-node115-dex-registry-limits/verify.py")
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
read, require, dest = lib.read, lib.require, lib.destination
START, END = 0x2C36770, 0x2C36937
OLD = HERE.parent / "RE-007-node115-dex-registry-register-generic"
FLAGS = "-C save-temps -C relocation-model=pie --remap-path-prefix=clearinghouses.rs=l1/src/dex_registry/clearinghouses.rs"
DROP = "drop_in_place$LT$ext..L1Error$GT$"
PINS = {
    0x46: (DROP, 4, 0x44E0810, None),
    0x75: ("ext7resolve", 9, 0x64E7B78, 0x3C4A730),
    0x109: ("main13dexreg_submit", 4, 0x2C343B0, None),
    0x188: (".rodata", 2, 0x7D3212, None),
    0x18F: (".data.rel.ro", 2, 0x648C5F8, None),
    0x196: (".data.rel.ro", 2, 0x648B990, None),
    0x1A6: ("13unwrap_failed", 9, 0x64DF6A0, 0x1680C30),
    0x1B5: (DROP, 4, 0x44E0810, None),
    0x1BD: ("_Unwind_Resume", 4, 0x63F0A50, None),
    0x1C3: ("16panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
}


def check_fields(body):
    for off, (_, _, va, _) in PINS.items():
        require(dest(body, START, off) == va, f"redirect at +{off:#x}")


def check_node(node, fdes):
    require(fdes[START] == END, "target extent")
    caller, site = 0x2C4D2F0, 0x2C4DD9D
    require(fdes[caller] == 0x2C4E2B8 and caller <= site < fdes[caller] - 5, "caller FDE")
    call = read(node, 0x2C4DD8A, 24, ".text")
    require(call[:-4] == bytes.fromhex("488d7c24104c8d8c24c00000004889f14c89e6e8")
            and dest(call, 0x2C4DD8A, 20) == START, "pinned caller arguments/call")
    relative = {r["r_offset"]: r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    for name, kind, va, callee in PINS.values():
        if kind == 9:
            read(node, va, 8, ".got")
            require(relative[va] == callee and callee in fdes, f"GOT {name}")
        elif kind == 4 and name != "_Unwind_Resume":
            require(va in fdes, f"direct FDE {name}")
    require(relative[0x648B990] == 0x434C18, "Location path relocation")
    require(relative[0x648C5F8] == 0x44E0810 and relative[0x648C610] == 0x46EF6D0
            and 0x46EF6D0 in fdes, "Debug vtable slots")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63F0A50, 2) == 0x64EE178, "unwind PLT")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    syms = node.get_section(table["sh_link"])
    require([syms.get_symbol(r["r_info_sym"]).name for r in table.iter_relocations()
             if r["r_offset"] == 0x64EE178 and r["r_info_type"] == 7 and r["r_addend"] == 0]
            == ["_Unwind_Resume"], "unwind import")
    body = read(node, START, END-START, ".text")
    check_fields(body)
    return body


def check_data(obj, section, off, node):
    data = section.data()
    va = PINS[off][2]
    if off == 0x188:
        require(data == read(node, va, 43, ".rodata"), "unwrap literal")
    elif off == 0x18F:
        drop, fmt = lib.relocations(obj, section)
        require(drop[:3] == (0, 1, 0) and DROP in drop[3] and fmt[:3] == (24, 1, 0)
                and "ext..L1Error$u20$as$u20$core..fmt..Debug$GT$3fmt" in fmt[3]
                and len(data) == 32 and data[8:24] == read(node, va+8, 16, ".data.rel.ro")
                == struct.pack("<QQ", 112, 16), "Debug shape/RELA slots")
    else:
        path, = lib.relocations(obj, section)
        require(off == 0x196 and path[:2] == (0, 1) and path[3].startswith(".rodata")
                and path[4].data()[path[2]:path[2]+37] == read(node, 0x434C18, 37, ".rodata")
                == b"l1/src/dex_registry/clearinghouses.rs" and len(data) == 24
                and data[8:] == read(node, va+8, 16, ".data.rel.ro")
                == struct.pack("<QII", 37, 11, 29), "Location path/coordinates")


def check_rows(body, rows):
    require([r["offset"] for r in rows] == list(PINS), "RELA field set")
    for row in rows:
        off = row["offset"]
        name, kind, _, _ = PINS[off]
        require(name in row["symbol"] and row["type"] == kind and row["addend"] == -4
                and row["value"] == 0 and row["width"] == 4 and body[off:off+4] == bytes(4),
                f"source symbol/RELA at +{off:#x}")


def inspect(obj, node):
    fn, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
           if s["st_info"]["type"] == "STT_FUNC" and "main15dexreg_register" in s.name]
    section = obj.get_section(fn["st_shndx"])
    body = section.data()
    require(fn["st_value"] == 0 and fn["st_size"] == len(body) == END-START, "compiled extent")
    rows = []
    for off, kind, add, symbol, ref, value in lib.relocations(obj, section):
        require(off in PINS, "unexpected RELA")
        if kind == 2:
            check_data(obj, ref, off, node)
        rows.append(dict(offset=off, width=4, type=kind, addend=add, symbol=symbol, value=value))
    check_rows(body, rows)
    return body, rows


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dex-register-", dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=FLAGS)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                       cwd=HERE, env=env, check=True)
        matches = []
        for path in Path(tmp, "release/deps").glob("main-*.rcgu.o"):
            blob = path.read_bytes()
            if not blob.startswith(b"\x7fELF"):
                continue
            obj = ELFFile(io.BytesIO(blob))
            if any("main15dexreg_register" in s.name for s in obj.get_section_by_name(".symtab").iter_symbols()):
                matches.append(obj)
        obj, = matches
        return obj


def registry_check(body, target, rels):
    registry = lib.bp.load_registry(ROOT)
    w, = [w for w in registry["windows"] if w["target"] == "node115"
          and w["start"] < END and START < w["end"]]
    rec, = [r for r in json.loads((OLD / "records.json").read_bytes())["records"] if r["start"] == START]
    require(w["id"] == rec["id"] and w["component"] == "dex-registry" and "dependency" not in w
            and (w["start"], w["end"]) == (START, END), "single owned interval")
    w, = packet_rows(ROOT, [w], OLD.name)
    base = OLD.relative_to(ROOT).as_posix()
    require(w["evidence"] == f"{base}/records.json" and w["relocations"] ==
            dict(path=f"{base}/records.json", pointer=["records", 0, "relocations"])
            and all(registry["evidence_sha256"][f"{base}/{name}"] == lib.digest((OLD / name).read_bytes())
                    for name in ("records.json", "bodies.bin")), "registered evidence hashes/pointer")
    source = w["source"]
    require((ROOT / source["path"]).read_bytes()[source["offset"]:source["offset"]+len(body)] == body
            and source["body_sha256"] == lib.digest(body) and w["target_body_sha256"] == lib.digest(target)
            and rec["relocations"] == rels, "unchanged compiled witness")
    print("Unique registered interval", w["id"], "before/after audit; no added window")


def reject(label, fn):
    try:
        fn()
    except (ValueError, AssertionError):
        print("REJECT", label)
        return
    raise ValueError(f"control accepted: {label}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write deterministic comparison.json")
    args = ap.parse_args()
    data = lib.BINARY_PATH.read_bytes()
    require(lib.digest(data) == lib.EXPECTED_BINARY_SHA256, "target digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "compiler")
    print(HERE.name, lib.digest(data), version, "RUSTFLAGS", FLAGS, flush=True)
    node = ELFFile(io.BytesIO(data))
    fdes = lib.load_fde_map()
    target = check_node(node, fdes)
    obj = build()
    body, rows = inspect(obj, node)
    rels = [{k: row[k] for k in ("offset", "width", "type", "addend")} for row in rows]
    registry_check(body, target, rels)
    require((body, rows) == inspect(build(), node), "two clean build drift")
    result = lib.bp.compare(body, target, rels)
    require(result["relocation_qualified"], "non-RELA mismatch")
    print("Two clean builds agree", lib.digest(body), result)
    print("Caller 0x2c4d2f0 site 0x2c4dd9d -> 0x2c36770")
    for row in rows:
        off = row["offset"]
        print(f"+{off:#x} {row['symbol']} -> {PINS[off][2]:#x}",
              f"GOT pointee {PINS[off][3]:#x}" if PINS[off][3] else "")
        bad = bytearray(target)
        bad[off] ^= 1
        require(lib.bp.compare(body, bad, rels)["relocation_qualified"], "mask control")
        reject(f"masked target redirect +{off:#x}", lambda: check_fields(bad))
        badrows = copy.deepcopy(rows)
        next(r for r in badrows if r["offset"] == off)["symbol"] = "wrong_callee_or_literal"
        reject(f"source symbol substitution +{off:#x}", lambda: check_rows(body, badrows))
    bad = bytearray(body)
    bad[0] ^= 1
    require(not lib.bp.compare(bad, target, rels)["relocation_qualified"], "opcode control")
    print("REJECT non-RELA opcode corruption")
    # Attack data identity independently of the artifact digest and text comparison.
    for va, section, label in [(0x7D3212, ".rodata", "message"), (0x434C18, ".rodata", "path"),
                               (0x648B9A0, ".data.rel.ro", "Location line"),
                               (0x648C600, ".data.rel.ro", "vtable size")]:
        bad = bytearray(data)
        sec = node.get_section_by_name(section)
        bad[sec["sh_offset"] + va - sec["sh_addr"]] ^= 1
        reject(label, lambda: inspect(obj, ELFFile(io.BytesIO(bad))))
    # Redirect the dynamic resolve GOT or a Debug slot while keeping text unchanged.
    table = node.get_section_by_name(".rela.dyn")
    for va in (0x64E7B78, 0x648C610):
        idx, = [i for i, r in enumerate(table.iter_relocations()) if r["r_offset"] == va]
        bad = bytearray(data)
        bad[table["sh_offset"] + idx * table["sh_entsize"] + 16] ^= 1
        reject(f"dynamic relocation {va:#x}", lambda: check_node(ELFFile(io.BytesIO(bad)), fdes))
    registry_check(body, target, rels)
    report = dict(target_sha256=lib.digest(data), start=START, end=END, compiler=version,
                  source_body_sha256=lib.digest(body), target_body_sha256=lib.digest(target),
                  comparison=result, bindings=[dict(**r, target_va=PINS[r['offset']][2],
                  got_pointee=PINS[r['offset']][3]) for r in rows], negative_controls=27,
                  clean_builds=2, new_windows=0, identity_gate=False)
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.write:
        (HERE / "comparison.json").write_text(serialized)
    else:
        require((HERE / "comparison.json").read_text() == serialized, "comparison drift")
    print("PASS 455 B; ten destinations bound; 27 controls rejected; no gate change")


if __name__ == "__main__":
    main()
