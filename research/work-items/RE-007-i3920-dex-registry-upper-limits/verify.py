#!/usr/bin/env python3
"""Replay the shared destination-limit probe against the two upper submit paths."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-007-node115-dex-registry-limits"
spec = importlib.util.spec_from_file_location("limits", BASE / "verify.py")
limits = importlib.util.module_from_spec(spec)
spec.loader.exec_module(limits)
require, read = limits.require, limits.read
digest, destination = limits.digest, limits.destination
START, END = 0x54F3710, 0x54F397E
ID = "node115-fp-dexreg-limits-54f3710"
EXPECTED_DIFF = [4, 5, 23, 24, 34, 35, 111, 112, 119, 120, 176, 177, 254, 255, 262, 263, 308, 309]
CALLERS = [(0x55788E0, 0x557AC36, 0x1330), (0x557AC40, 0x557CF96, 0x7C0)]
LOOKUPS = {0xDE2: (0x64E5AA8, 0x446B2F0), 0xE3A: (0x64E5AA8, 0x446B2F0),
           0xE7B: (0x64E7B70, 0x421A680)}


def submit(code, start, vector):
    """Check all differences in the two guard and argument setup blocks."""
    mode = vector + 0x3D8
    for off, prefix, field in [(0xDCD, "498d9c24", vector), (0xDED, "80b9", mode),
                               (0xE40, "4180bc24", mode), (0xF6E, "498bb424", vector + 8),
                               (0xF76, "498b9424", vector + 16)]:
        expected = bytes.fromhex(prefix) + struct.pack("<I", field)
        if field == mode:
            expected += b"\x01"
        require(code.startswith(expected, off), f"state field {start+off:#x}")
    for off, (slot, _) in LOOKUPS.items():
        require(code.startswith(b"\xff\x15", off) and destination(code, start, off + 2) == slot,
                "submit lookup")
    require(code[0xFA7] == 0xE8 and destination(code, start, 0xFA8) == START and
            code.startswith(bytes.fromhex("6681bc24d0010000a2010f85"), 0xFAC), "limit call / Ok")
    require(code.startswith(bytes.fromhex("49c1ee02"), 0xF4A) and
            code.startswith(bytes.fromhex("4c89742410"), 0xF7E), "amount")
    return code[0xDCD:0xEA0] + code[0xF47:0xFBC]


def reject(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError(f"{check.__name__} accepted a mutation")


def bindings(node, fdes):
    relative = {r["r_offset"]: r["r_addend"] for r in
                node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    for _, kind, va, callee in limits.PINS.values():
        if kind == 4 and va != 0x63F0A50:
            require(va in fdes, "direct callee")
        if kind == 9:
            read(node, va, 8, ".got")
            require(relative[va] == callee and callee in fdes, "limit GOT")
    for slot, function in [*LOOKUPS.values(), (0x648C5F8, 0x44E0810), (0x648C610, 0x46EF6D0),
                           (0x648C4B0, 0x44DD1B0), (0x648C4B8, 0x44DB370), (0x64FDA80, 0x44E9F40)]:
        require(relative[slot] == function and function in fdes, "data or submit function")
    for slot, _ in LOOKUPS.values():
        read(node, slot, 8, ".got")
    require(relative[0x648B990] == 0x434C18 and relative[0x648C4C0] == 0x44E31F
            and 0x648C498 not in relative, "Locations / null drop")
    stub = read(node, 0x63F0A50, 6, ".plt")
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63F0A50, 2) == 0x64EE178, "PLT")
    read(node, 0x64EE178, 8, ".got.plt")
    table = node.get_section_by_name(".rela.plt")
    symbols = node.get_section(table["sh_link"])
    require([symbols.get_symbol(r["r_info_sym"]).name for r in table.iter_relocations()
             if r["r_offset"] == 0x64EE178 and r["r_info_type"] == 7] == ["_Unwind_Resume"], "jump slot")
    blocks = []
    for start, end, vector in CALLERS:
        require(fdes[start] == end, "submit FDE")
        code = read(node, start, end - start, ".text")
        blocks.append(submit(code, start, vector))
        reject(submit, code, start, vector ^ 0x1330 ^ 0x7C0)
        for offset in (0xDE4, 0xE3C, 0xE7D, 0xFA8, 0xFB4, 0xF4D):
            bad = bytearray(code)
            bad[offset] ^= 1
            reject(submit, bad, start, vector)
        print(f"{start:#x} vector {vector:#x} mode {vector+0x3d8:#x} site {start+0xfa7:#x} "
              f"-> {START:#x} blocks {digest(blocks[-1])} 7 controls passed")
    diff = [i for i, (a, b) in enumerate(zip(*blocks)) if a != b]
    print("Differing byte offsets across the two concatenated blocks", diff)
    require(diff == EXPECTED_DIFF, "other submit differences")


def fields(target):
    for off, (_, _, va, _) in limits.PINS.items():
        require(destination(target, START, off) == va, f"wrong destination at +{off:#x}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    data = limits.BINARY_PATH.read_bytes()
    require(digest(data) == limits.EXPECTED_BINARY_SHA256, "node digest")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(compiler.startswith("rustc 1.95.0 "), compiler)
    print(HERE.name, digest(data), compiler, "pyelftools", limits.elftools.__version__)
    node = ELFFile(io.BytesIO(data))
    fdes = limits.load_fde_map()
    require(fdes[START] == END, "limit FDE")
    bindings(node, fdes)
    target = read(node, START, END - START, ".text")
    fields(target)
    (ROOT / "work").mkdir(exist_ok=True)
    print(BASE.name, "probe", limits.FLAGS, "cargo +1.95.0 build --release --offline --locked --quiet")
    body, result = limits.build(node, target)
    require((body, result) == limits.build(node, target), "clean builds differ")
    require(body == (BASE / "body.bin").read_bytes(), "shared unlinked body")
    print("Two clean builds agree", digest(body), result["comparison"])
    rows = result["relocations"]
    require(len(rows) == 24, "RELA count")
    for row in rows:
        off = row["offset"]
        print(hex(off), row["symbol"], row["destination"], row["got_pointee"])
        for i in range(off, off + 4):
            bad = bytearray(target)
            bad[i] ^= 1
            require(limits.bp.compare(body, bad, rows)["relocation_qualified"], "control not masked")
            reject(fields, bad)
    for i in range(len(body)):
        if not any(off <= i < off + 4 for off in limits.PINS):
            bad = bytearray(body)
            bad[i] ^= 1
            require(not limits.bp.compare(bad, target, rows)["relocation_qualified"], "opcode change")
    print("Rejected 96 masked changes and 526 unmasked changes")
    result.update(target_sha256=digest(data), start=START, end=END, compiler=compiler,
                  flags=limits.FLAGS, id=ID, callers=[hex(s+0xFA7) for s, _, _ in CALLERS])
    records = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    registry = limits.bp.load_registry(ROOT)
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < END and START < w["end"]]
    path = HERE / "records.json"
    if args.prepare:
        require(not overlaps, "prior overlap")
        path.write_bytes(records)
        print("No prior overlap")
        return
    evidence = path.relative_to(ROOT).as_posix()
    source = (BASE / "body.bin").relative_to(ROOT).as_posix()
    require(path.read_bytes() == records and registry["evidence_sha256"][evidence] == digest(records)
            and registry["evidence_sha256"][source] == digest(body), "evidence")
    w, = overlaps
    require((w["id"], w["start"], w["end"], w["component"]) == (ID, START, END, "dex-registry")
            and w["source"] == dict(path=source, encoding="binary", offset=0, length=len(body),
                                    body_sha256=digest(body))
            and w["target_body_sha256"] == digest(target) and w["evidence"] == evidence
            and w["relocations"] == dict(path=evidence, pointer=["relocations"]), "registry")
    print("PASS one exact registry interval, all 24 RELA destinations bound")


if __name__ == "__main__":
    main()
