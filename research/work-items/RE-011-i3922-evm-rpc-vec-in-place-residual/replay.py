#!/usr/bin/env python3
"""Static/offline replay for node #115 RPC helper 0x231d650.

Builds three independently authored safe-Rust controls offline, runs only the
primary control's tests, and preserves their extent mismatches. The captured
node is read for static bytes/FDE/xrefs and is never executed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x231D650
END = 0x231D71A
EXPECTED_SIZES = {"primary": 222, "plain-collect": 367, "unwind-drop": 330}
RELOCATIONS = [
    {"offset": 127, "width": 4, "kind": 4, "addend": -4, "destination": 0x27870E0, "meaning": "in-place collection guard/cleanup"},
    {"offset": 146, "width": 4, "kind": 4, "addend": -4, "destination": 0x2829630, "meaning": "registered IntoIter drop"},
    {"offset": 176, "width": 4, "kind": 4, "addend": -4, "destination": 0x2302A30, "meaning": "nested in-place unwind cleanup"},
    {"offset": 192, "width": 4, "kind": 4, "addend": -4, "destination": 0x63F0A50, "meaning": "_Unwind_Resume"},
    {"offset": 198, "width": 4, "kind": 9, "addend": -4, "destination": 0x64DF4C0, "resolved_destination": 0x1680CAB, "meaning": "GOT core::panicking::panic_in_cleanup"},
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs)


def normalized_disassembly(text):
    """Remove objdump's padding so archived evidence passes Git whitespace checks."""
    return "\n".join(line.rstrip() for line in text.splitlines()) + "\n"


def load_elf(path):
    data = Path(path).read_bytes()
    return data, {s["name"]: s for s in sections(data)}


def read_va(data, secs, va, size):
    for sec in secs.values():
        if sec["address"] <= va and va + size <= sec["address"] + sec["size"]:
            off = sec["offset"] + va - sec["address"]
            return data[off:off + size]
    raise AssertionError(f"unmapped virtual address {va:#x}")


def body_at(data, secs, start, end):
    return read_va(data, secs, start, end - start)


def branch_target(data, secs, site, expected):
    raw = read_va(data, secs, site, 5)
    assert raw[0] == 0xE8
    actual = site + 5 + struct.unpack_from("<i", raw, 1)[0]
    assert actual == expected, (hex(site), hex(actual), hex(expected))
    return actual


def relative_relocations(data, secs):
    output = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            output[r_off] = r_add
    return output


def decode_relocations(body, relative):
    rows = []
    for spec in RELOCATIONS:
        disp = struct.unpack_from("<i", body, spec["offset"])[0]
        dest = START + spec["offset"] + 4 + disp
        row = dict(spec)
        row["destination"] = hex(dest)
        if "resolved_destination" in spec:
            row["resolved_destination"] = hex(relative.get(dest, -1))
        rows.append(row)
    return rows


def validated_relocations(body, relative):
    rows = decode_relocations(body, relative)
    for row, spec in zip(rows, RELOCATIONS):
        assert row["destination"] == hex(spec["destination"]), (row, spec)
        if "resolved_destination" in spec:
            assert row["resolved_destination"] == hex(spec["resolved_destination"])
    return rows


def corruption_controls(target, relative):
    baseline = compare(target, target, RELOCATIONS)
    nonrel = bytearray(target)
    nonrel[0] ^= 1
    nonrel_result = compare(bytes(nonrel), target, RELOCATIONS)
    assert nonrel_result["raw_equal_bytes"] == 201 and not nonrel_result["relocation_qualified"]
    reloc = bytearray(target)
    reloc[127] ^= 1
    reloc_result = compare(bytes(reloc), target, RELOCATIONS)
    assert reloc_result["raw_equal_bytes"] == 201 and reloc_result["relocation_qualified"]
    assert decode_relocations(bytes(reloc), relative)[0]["destination"] != hex(RELOCATIONS[0]["destination"])
    unmasked = compare(bytes(reloc), target, [])
    assert not unmasked["relocation_qualified"]
    return {
        "baseline": baseline,
        "non_relocation_flip_offset": 0,
        "non_relocation_flip": nonrel_result,
        "relocation_flip_offset": 127,
        "relocation_flip": reloc_result,
        "changed_destination_rejected": decode_relocations(bytes(reloc), relative)[0]["destination"],
        "same_flip_without_required_mask": unmasked,
        "target_hash_flip_rejected": sha(nonrel) != sha(target),
    }


def symbols(binary):
    output = {}
    for line in run(["nm", "-S", "-n", "-C", str(binary)]).splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            address, size, _kind, name = parts
            output[name] = (int(address, 16), int(size, 16))
    return output


def collector_body(binary, variant):
    data, secs = load_elf(binary)
    syms = symbols(binary)
    finish_name = "node115_rpc_vec_collect::finish"
    finish_start, finish_size = syms[finish_name]
    collector_name = finish_name
    start, size = finish_start, finish_size
    if variant != "primary":
        disassembly = run(["objdump", "-d", "-C", f"--start-address={finish_start}", f"--stop-address={finish_start + finish_size}", str(binary)])
        destinations = [int(x, 16) for x in re.findall(r"(?:call|jmp)\s+([0-9a-f]+)\s+<", disassembly)]
        selected = None
        for name, (address, candidate_size) in syms.items():
            if address in destinations and "from_iter" in name:
                selected = (name, address, candidate_size)
                break
        assert selected is not None, disassembly
        collector_name, start, size = selected
    assert size == EXPECTED_SIZES[variant], (variant, collector_name, size)
    body = body_at(data, secs, start, start + size)
    disassembly = run(["objdump", "-d", "-C", f"--start-address={start}", f"--stop-address={start + size}", str(binary)])
    disassembly = normalized_disassembly(disassembly.replace(str(binary), "<candidate>"))
    return body, {"symbol": collector_name, "address": hex(start), "bytes": size, "finish_symbol": finish_name, "finish_bytes": finish_size}, disassembly


def build(variant, temp_root):
    harness = temp_root / f"harness-{variant}"
    shutil.copytree(HERE / "harness", harness)
    if variant != "primary":
        shutil.copy2(HERE / "controls" / variant / "lib.rs", harness / "src/lib.rs")
        shutil.copy2(HERE / "controls" / variant / "main.rs", harness / "src/main.rs")
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(temp_root / f"target-{variant}"))
    log = run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"], cwd=harness, env=env, stderr=subprocess.STDOUT)
    if variant == "primary":
        log += run(["cargo", "+1.95.0", "test", "--release", "--offline", "--locked"], cwd=harness, env=env, stderr=subprocess.STDOUT)
    binary = temp_root / f"target-{variant}" / "release" / "node115-rpc-vec-collect"
    body, metadata, disassembly = collector_body(binary, variant)
    return body, metadata, disassembly, log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target, secs = load_elf(ROOT / TARGET_REL)
    assert sha(target) == TARGET_SHA256
    target_body = body_at(target, secs, START, END)
    relative = relative_relocations(target, secs)
    relocations = validated_relocations(target_body, relative)
    _, fdes, _ = fde_extents(target)
    fde = next(f for f in fdes if f["start"] == START)
    assert fde["end"] == END and fde["section"] == ".text"
    xrefs = [hex(branch_target(target, secs, site, START)) for site in (0x2A241D9, 0x2A279C1)]
    assert xrefs == [hex(START), hex(START)]

    with tempfile.TemporaryDirectory(prefix="node115-rpc-vec-in-place-") as tmp:
        temp_root = Path(tmp)
        builds = {}
        for variant in EXPECTED_SIZES:
            builds[variant] = build(variant, temp_root)
        doc = {
            "schema_version": 1,
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "extent": {"start": hex(START), "end": hex(END), "bytes": 202, "body_sha256": sha(target_body)},
            "fde": {k: (hex(fde[k]) if k in ("fde", "cie", "lsda") else fde[k]) for k in ("fde", "cie", "start", "end", "lsda", "section")},
            "direct_xrefs": [{"site": "0x2a241d9", "caller": "0x2a238e0", "destination": xrefs[0]}, {"site": "0x2a279c1", "caller": "0x2a26d40", "destination": xrefs[1]}],
            "observed_semantics": "Move remaining 40-byte IntoIter elements to the allocation start, return a Vec with original capacity and computed remaining length, then clean up the iterator; unwind path resumes after guard cleanup.",
            "inferred_family": "alloc::vec::in_place_collect::from_iter_in_place over a map adapter; exact element type and source expression unresolved",
            "toolchain": run(["rustc", "+1.95.0", "-Vv"]).strip().splitlines(),
            "build": {"offline": True, "locked": True, "dependencies": [], "opt_level": 3, "overflow_checks": True, "lto": "thin", "codegen_units": 16},
            "relocations": relocations,
            "corruption_controls": corruption_controls(target_body, relative),
            "candidates": {},
            "claim": "negative extent-mismatch evidence only; no byte-equality or gate credit",
        }
        for variant, (body, metadata, disassembly, build_log) in builds.items():
            metadata.update({"body_path": f"bodies/{variant}.bin", "body_sha256": sha(body), "disassembly": f"disassembly/{variant}.txt", "comparison": {"same_extent": False, "target_bytes": 202, "candidate_bytes": len(body), "relocation_qualified": False, "reason": "different complete-function extent and control flow; no aligned-byte or normalization credit"}})
            doc["candidates"][variant] = metadata
        target_disassembly = run(["objdump", "-d", f"--start-address={START}", f"--stop-address={END}", str(ROOT / TARGET_REL)])
        target_disassembly += run(["objdump", "-d", "--start-address=0x2a241d0", "--stop-address=0x2a241e5", str(ROOT / TARGET_REL)])
        target_disassembly += run(["objdump", "-d", "--start-address=0x2a279b8", "--stop-address=0x2a279cd", str(ROOT / TARGET_REL)])
        target_disassembly = normalized_disassembly(target_disassembly)
        if args.write:
            (HERE / "bodies").mkdir(exist_ok=True)
            (HERE / "disassembly").mkdir(exist_ok=True)
            (HERE / "bodies" / "target.bin").write_bytes(target_body)
            for variant, (body, metadata, disassembly, build_log) in builds.items():
                (HERE / "bodies" / f"{variant}.bin").write_bytes(body)
                (HERE / "disassembly" / f"{variant}.txt").write_text(disassembly, encoding="utf-8")
            (HERE / "disassembly" / "target-and-xrefs.txt").write_text(target_disassembly, encoding="utf-8")
            (HERE / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            (HERE / "offline.log").write_text("\n".join(f"CONTROL {variant}\n{builds[variant][3]}" for variant in EXPECTED_SIZES), encoding="utf-8")
        else:
            previous = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
            assert previous == doc, "rebuilt comparison differs from committed comparison.json"
            assert (HERE / "bodies" / "target.bin").read_bytes() == target_body
            assert (HERE / "disassembly" / "target-and-xrefs.txt").read_text(encoding="utf-8") == target_disassembly
            for variant, (body, metadata, disassembly, build_log) in builds.items():
                assert (HERE / "bodies" / f"{variant}.bin").read_bytes() == body
                assert (HERE / "disassembly" / f"{variant}.txt").read_text(encoding="utf-8") == disassembly
        print(json.dumps({"target": doc["extent"], "candidates": {k: {"bytes": v["bytes"], "sha256": v["body_sha256"], "same_extent": False} for k, v in doc["candidates"].items()}, "corruption_controls": doc["corruption_controls"]}, indent=2))
        print("VERIFIED: target hash/FDE/xrefs, five relocation masks and controls, three offline extents, primary authored tests")


if __name__ == "__main__":
    main()
