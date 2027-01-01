#!/usr/bin/env python3
"""Verify the two upper vault lookups and first clearinghouse dispatch against Linux x86-64 node #115."""
import argparse
import importlib.util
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


spec = importlib.util.spec_from_file_location(
    "vote", HERE.parent / "RE-007-node115-dex-registry-vote-event/verify.py")
vote = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vote)
require, read, destination = vote.require, vote.read, vote.dest
digest, relocations, FLAGS = vote.limits.digest, vote.limits.relocations, vote.limits.FLAGS
# Layout name, FDE start, dispatch table, caller, tag 52 arm and call.
SITES = [
    ("short", 0x54CB650, 0x92246C, 0x538CD30, 0x538F0FF, 0x538F171),
    ("long", 0x54CB960, 0x9226B4, 0x5397B50, 0x5399F1F, 0x5399F91),
]
SIZE = 777
PINS = {
    0x05D: ("memcmp", 9, 0x64DFB50, None),
    0x12E: ("dexreg_vault6locate", 4, 0x57F8FF0, None),
    0x1F3: (vote.ERROR, 4, 0x44E0810, None),
    0x22F: ("support6modify", 9, 0x64E7998, 0x44AD030),
    0x270: ("_rjem_sdallocx", 9, 0x64DF4A0, 0x635DE30),
    0x28A: ("_rjem_sdallocx", 9, 0x64DF4A0, 0x635DE30),
    0x2AD: (".rodata", 2, 0x7D3212, None),
    0x2B4: (".data.rel.ro", 2, 0x648C5F8, None),
    0x2BB: (".data.rel.ro", 2, 0x648B990, None),
    0x2CB: ("13unwrap_failed", 9, 0x64DF6A0, 0x1680C30),
    0x2DA: ("drop_in_place$LT$support..Action$GT$", 4, 0x5638E90, None),
    0x2E2: ("_Unwind_Resume", 4, 0x63F0A50, None),
    0x2EF: (vote.ERROR, 4, 0x44E0810, None),
    0x2F7: ("drop_in_place$LT$support..Action$GT$", 4, 0x5638E90, None),
    0x2FF: ("_Unwind_Resume", 4, 0x63F0A50, None),
    0x305: ("16panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
}


def check_fields(body, start):
    for off, (_, _, va, _) in PINS.items():
        require(destination(body, start, off) == va, f"redirect at +{off:#x}")


def check_site(node, fdes, site_info):
    name, start, table, caller, arm, site = site_info
    require(fdes[start] == start + SIZE, "vault wrapper extent")
    head = read(node, caller + 17, 46, ".text")
    require(head[:33] == bytes.fromhex("4989d54989f7488b2e4889e84883e814b94d000000480f43c848897c2408488d05")
            and destination(head, caller+17, 33) == table and head[37:] == bytes.fromhex("48630c884801c1ffe1"),
            "outer table")
    require(table + struct.unpack("<i", read(node, table + 4*(52-20), 4, ".rodata"))[0] == arm,
            "tag 52 arm")
    call = read(node, site, 12, ".text")
    require(caller < arm < site < fdes[caller]-12 and call[0] == 0xE8
            and destination(call, site, 1) == start and call[5:] == bytes.fromhex("66817c2420a201"),
            "call and result")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm_lite(read(node, arm, site-arm+5, ".text"), arm))
    require(ops[-1][:3] == (site, 5, "call") and all(not op.startswith(("j", "ret")) for _, _, op, _ in ops),
            "dispatch arm flow")
    print(f"{name} caller {caller:#x}, tag 52 arm {arm:#x}, call {site:#x} -> {start:#x}", call.hex())
    target = read(node, start, SIZE, ".text")
    check_fields(target, start)
    return target


def check_dependencies(node, fdes):
    dyn = node.get_section_by_name(".rela.dyn")
    symbols = node.get_section(dyn["sh_link"])
    relative = {}
    for rel in dyn.iter_relocations():
        if rel["r_info_type"] == 8 and rel["r_info_sym"] == 0:
            relative[rel["r_offset"]] = rel["r_addend"]
        if rel["r_offset"] == 0x64DFB50:
            require(rel["r_info_type"] == 6 and rel["r_addend"] == 0, "memcmp GLOB_DAT")
            relative[0x64DFB50] = symbols.get_symbol(rel["r_info_sym"]).name
    for name, kind, va, callee in PINS.values():
        if kind == 9:
            read(node, va, 8, ".got")
            if name == "memcmp":
                require(relative[va] == name, "memcmp import")
            else:
                require(relative[va] == callee and callee in fdes, "GOT pointee")
        elif kind == 4 and name != "_Unwind_Resume":
            require(va in fdes, "direct callee")
    require(relative[0x648B990] == 0x434C18 and relative[0x648C5F8] == 0x44E0810
            and relative[0x648C610] == 0x46EF6D0 and 0x46EF6D0 in fdes, "Location / Debug")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63F0A50, 2) == 0x64EE178, "PLT")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    syms = node.get_section(table["sh_link"])
    require([syms.get_symbol(x["r_info_sym"]).name for x in table.iter_relocations()
             if x["r_offset"] == 0x64EE178 and x["r_info_type"] == 7] == ["_Unwind_Resume"], "jump slot")


def extract(obj, func, node, target):
    section = obj.get_section(func["st_shndx"])
    body = section.data()
    require(func["st_value"] == 0 and func["st_size"] == len(body) == SIZE, "extent")
    rows = []
    for off, kind, add, symbol, ref, value in relocations(obj, section):
        fragment, expected_kind, va, pointee = PINS[off]
        require(fragment in symbol and kind == expected_kind and add == -4 and value == 0, (off, symbol))
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == 2:
            vote.check_data(obj, ref, value, node, va)
        rows.append(dict(offset=off, width=4, type=kind, addend=add, symbol=symbol, symbol_offset=value,
                         destination=hex(va), got_pointee=hex(pointee) if pointee else None))
    require([r["offset"] for r in rows] == list(PINS), "missing or extra fields")
    result = bp.compare(body, target, rows)
    require(result["relocation_qualified"], result)
    return body, dict(symbol=func.name, relocations=rows, comparison=result,
                      target_body_sha256=digest(target), source_body_sha256=digest(body))


def build(node, targets):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                       cwd=HERE / "probe", env=dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=tmp, CARGO_BUILD_JOBS="8"),
                       check=True)
        results = {}
        for path in (Path(tmp) / "release/deps").glob("dexreg_vault-*.rcgu.o"):
            data = path.read_bytes()
            if data.startswith(b"\x7fELF"):
                obj = ELFFile(io.BytesIO(data))
                for func in obj.get_section_by_name(".symtab").iter_symbols():
                    if func["st_info"]["type"] != "STT_FUNC":
                        continue
                    for name, *_ in SITES:
                        if f"vault_{name}17h" in func.name:
                            require(name not in results, "duplicate wrapper")
                            results[name] = extract(obj, func, node, targets[name])
        require(results.keys() == targets.keys(), "missing function")
        return results


def controls(body, target, rows, start):
    for off in PINS:
        bad = bytearray(target)
        bad[off] ^= 1
        require(bp.compare(body, bad, rows)["relocation_qualified"], "control not masked")
        try:
            check_fields(bad, start)
        except ValueError:
            continue
        raise ValueError("masked change accepted")
    for off in range(len(body)):
        if not any(start <= off < start + 4 for start in PINS):
            bad = bytearray(body)
            bad[off] ^= 1
            require(not bp.compare(bad, target, rows)["relocation_qualified"], "opcode change")
    for off, alternate in [(0x12E, 0x24CD450), (0x2DA, 0x2C9D6A0), (0x2F7, 0x2C9D6A0)]:
        bad = bytearray(target)
        struct.pack_into("<i", bad, off, alternate - start - off - 4)
        require(bp.compare(body, bad, rows)["relocation_qualified"], "twin field not masked")
        try:
            check_fields(bad, start)
        except ValueError:
            continue
        raise ValueError("foreign helper accepted")
    print("Rejected 3 alternate helpers, 16 masked destination changes and 713 unmasked byte changes")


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
    print("capstone", capstone.__version__, "cargo +1.95.0 build --release --offline --locked", FLAGS)
    fdes = load_fde_map()
    check_dependencies(node, fdes)
    targets = {site[0]: check_site(node, fdes, site) for site in SITES}
    registry = bp.load_registry(ROOT)
    (ROOT / "work").mkdir(exist_ok=True)
    results = build(node, targets)
    require(results == build(node, targets), "clean builds differ")
    base = HERE.relative_to(ROOT).as_posix()
    for name, start, table, caller, arm, call in SITES:
        target = targets[name]
        body, result = results[name]
        print(name, "two clean builds agree", digest(body), result["comparison"])
        controls(body, target, result["relocations"], start)
        other, = [b for n, (b, _) in results.items() if n != name]
        require(not bp.compare(other, target, result["relocations"])["relocation_qualified"], "layout swap")
        end = start + SIZE
        ident = f"node115-i3920-vault-{start:x}"
        result.update(target_sha256=digest(data), start=start, end=end, compiler=compiler, flags=FLAGS,
                      id=ident, table=table, caller=caller, arm=arm, call=call)
        records = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
        overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                    and w["start"] < end and start < w["end"]]
        require(len(overlaps) == int(not args.prepare), "unexpected overlap")
        files = {f"{name}.json": records, f"{name}.bin": body}
        if args.prepare:
            for path, value in files.items():
                (HERE / path).write_bytes(value)
            print("No prior overlap")
            continue
        for path, value in files.items():
            require((HERE / path).read_bytes() == value
                    and registry["evidence_sha256"][f"{base}/{path}"] == digest(value), path)
        w, = overlaps
        if w["id"] == f"node115-xcopy-{start:x}":
            require((w["start"], w["end"], w["component"]) == (start, end, "vaults")
                    and w["source"]["length"] == SIZE and w["source"]["body_sha256"] == digest(body)
                    and w["target_body_sha256"] == digest(target), "registry")
            print("PASS already registered by RE-001-node115-exact-copy-registration with the same compiled body,"
                  " all 16 RELA destinations bound")
            continue
        require((w["id"], w["start"], w["end"], w["component"]) == (ident, start, end, "vaults")
                and w["source"]["path"] == f"{base}/{name}.bin" and w["source"]["offset"] == 0
                and w["source"]["length"] == SIZE and w["source"]["body_sha256"] == digest(body)
                and w["target_body_sha256"] == digest(target) and w["evidence"] == f"{base}/{name}.json"
                and w["relocations"] == dict(path=w["evidence"], pointer=["relocations"]), "registry")
        print("PASS one exact registry interval, all 16 RELA destinations bound")


if __name__ == "__main__":
    main()
