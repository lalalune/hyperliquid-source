#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking verification for node #115 first-party evm `gas_to_hype_wei` (`0x38c2000`, 171 B).

Zero native-displacement reading:
- GOTPCREL (`__udivti3@got`, `0x64dfaf8`): independently recovered from non-`evm` `assets` witness
  `node115-fp-claim-value-434f790` (offset 101).
- PLT32 (`drop_in_place::<Error>`, `0x38f6320`): no independent non-`evm` witness in registry, so
  kept honestly masked (`1` surviving relocation, `167/171 B = 97.66%` raw-equal, `0` non-reloc diffs).

Cross-host deterministic (zero runtime version fields in comparison.json) and `-O`-safe.
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-011-i3918-evm-gas-to-hype-wei-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_ID = "node115-fp-i3918-evm-gas-to-hype-wei-38c2000"
TARGET_START = 0x38C2000
TARGET_SIZE = 171
UDIVTI3_WITNESS_ID = "node115-fp-claim-value-434f790"


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_rels(w: dict) -> list:
    rref = w["relocations"]
    if isinstance(rref, list):
        return rref
    doc = json.loads((ROOT / rref["path"]).read_text())
    cur = doc
    for k in rref["pointer"]:
        cur = cur[k]
    return cur


def recover_udivti3_got(elf: bytes, ttext: dict, w: dict) -> int:
    check(w["component"] != "evm", f"Witness {w['id']} must not belong to evm")
    s = w["start"]
    gots = [r for r in resolve_rels(w) if r.get("kind", r.get("type")) == 9]
    check(len(gots) >= 1, f"Expected GOTPCREL in witness {w['id']}")
    # Verify offset 101 in node115-fp-claim-value-434f790
    matches = [r for r in gots if r["offset"] == 101]
    check(len(matches) == 1, f"Expected GOTPCREL at off=101 in {w['id']}")
    r = matches[0]
    disp = struct.unpack_from("<i", elf, ttext["offset"] + (s - ttext["address"]) + r["offset"])[0]
    return s + r["offset"] + disp - r.get("addend", -4)


def find_rustc_195() -> list[str]:
    rustup_bin = Path("/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc")
    if rustup_bin.exists():
        return [str(rustup_bin)]
    rustc = shutil.which("rustc")
    if rustc:
        ver = subprocess.run([rustc, "--version"], capture_output=True, text=True, check=True).stdout
        if "1.95.0" in ver:
            return [rustc]
        r2 = subprocess.run([rustc, "+1.95.0", "--version"], capture_output=True, text=True)
        if r2.returncode == 0 and "1.95.0" in r2.stdout:
            return [rustc, "+1.95.0"]
    raise RuntimeError("rustc 1.95.0 not found")


def compile_body(rustc_cmd: list[str], out_obj: Path) -> tuple[bytes, list[dict]]:
    cmd = rustc_cmd + [
        "--edition=2021",
        "--crate-type=bin",
        "-C",
        "opt-level=3",
        "-C",
        "overflow-checks=yes",
        "-C",
        "codegen-units=1",
        "--emit=obj",
        "-o",
        str(out_obj),
        str(PACKET_DIR / "evm_gas_fee.rs"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    check(proc.returncode == 0, f"rustc failed:\n{proc.stderr}")
    check(proc.stderr.strip() == "", f"Expected 0 compiler warnings, got:\n{proc.stderr}")
    obj = out_obj.read_bytes()
    osecs = sections(obj)
    matches = [
        s
        for s in osecs
        if "gas_to_hype_wei" in s["name"] and s["name"].startswith(".text.") and s["size"] == TARGET_SIZE
    ]
    check(len(matches) == 1, f"Expected 1 gas_to_hype_wei ({TARGET_SIZE}B) section, got {len(matches)}")
    sec = matches[0]
    body = obj[sec["offset"] : sec["offset"] + TARGET_SIZE]
    rels = []
    for rs in osecs:
        if rs["name"] == ".rela" + sec["name"]:
            for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                ro, ri, ra = struct.unpack_from("<QQq", obj, off)
                rels.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
    rels.sort(key=lambda r: r["offset"])
    return body, rels


def verify_or_build(mode: str) -> None:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]

    bw = json.loads((ROOT / "research/byte-windows.json").read_text())
    by_id = {w["id"]: w for w in bw["windows"]}
    ov = [w["id"] for w in bw["windows"] if not (w["end"] <= TARGET_START or w["start"] >= TARGET_START + TARGET_SIZE)]
    check(len(ov) == 0, f"{WINDOW_ID} overlaps existing windows: {ov}")

    udivti3_got = recover_udivti3_got(elf, ttext, by_id[UDIVTI3_WITNESS_ID])

    double_build_verified = False
    if mode in ("build", "double-build"):
        rustc_cmd = find_rustc_195()
        with tempfile.TemporaryDirectory() as td:
            unlinked, rels = compile_body(rustc_cmd, Path(td) / "a.o")
            if mode == "double-build":
                unlinked2, rels2 = compile_body(rustc_cmd, Path(td) / "b.o")
                check(unlinked == unlinked2 and rels == rels2, "Double-build non-determinism detected")
                double_build_verified = True
    else:
        cur = json.loads((PACKET_DIR / "comparison.json").read_text())
        unlinked = (PACKET_DIR / "unlinked.bin").read_bytes()
        rec0 = cur["records"][0]
        rels = sorted(
            [
                {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
                for f in rec0["placed_fields"] + rec0["relocations"]
            ],
            key=lambda r: r["offset"],
        )

    check(len(unlinked) == TARGET_SIZE and len(rels) == 2, f"Unexpected shape: len={len(unlinked)}, rels={len(rels)}")
    tbody = elf[
        ttext["offset"] + (TARGET_START - ttext["address"]) : ttext["offset"] + (TARGET_START + TARGET_SIZE - ttext["address"])
    ]

    cmp_before = compare(unlinked, tbody, rels)
    check(
        cmp_before["relocation_qualified"],
        f"Unlinked failed relocation_qualified: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
    )

    placed_fields = []
    remaining_rels = []
    placed = bytearray(unlinked)
    orig_slots = []
    for r in rels:
        if r["kind"] == 9:
            off = r["offset"]
            orig_slots.append((off, bytes(placed[off : off + 4])))
            disp = udivti3_got + r["addend"] - (TARGET_START + off)
            struct.pack_into("<i", placed, off, disp)
            placed_fields.append({**r, "destination": udivti3_got, "basis": f"witness_got:{UDIVTI3_WITNESS_ID}:__udivti3"})
        else:
            remaining_rels.append(r)

    cmp_after = compare(bytes(placed), tbody, remaining_rels)
    check(cmp_after["relocation_qualified"], "Placed body failed relocation_qualified")
    check(cmp_after["raw_equal_bytes"] == 167, f"Expected 167 raw-equal bytes, got {cmp_after['raw_equal_bytes']}")

    # Reversibility control.
    reverted = bytearray(placed)
    for off, orig4 in orig_slots:
        reverted[off : off + 4] = orig4
    check(bytes(reverted) == unlinked, "Reversibility failed")

    # Negative controls: +8 shift on placed GOT slot + 1-bit flip on byte 0.
    for f in placed_fields:
        off = f["offset"]
        bad8 = bytearray(placed)
        struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (TARGET_START + off))
        check(not compare(bytes(bad8), tbody, remaining_rels)["relocation_qualified"], "+8 shift control failed")

    flipped = bytearray(placed)
    flipped[0] ^= 0x01
    check(not compare(bytes(flipped), tbody, remaining_rels)["relocation_qualified"], "1-bit flip control failed")

    rec = {
        "id": WINDOW_ID,
        "component": "evm",
        "symbol": "gas_to_hype_wei",
        "start_va": hex(TARGET_START),
        "end_va": hex(TARGET_START + TARGET_SIZE),
        "start": TARGET_START,
        "end": TARGET_START + TARGET_SIZE,
        "size": TARGET_SIZE,
        "target_body_sha256": sha256_bytes(tbody),
        "unlinked_body_sha256": sha256_bytes(unlinked),
        "placed_body_sha256": sha256_bytes(bytes(placed)),
        "raw_equal_before": cmp_before["raw_equal_bytes"],
        "raw_equal_after": cmp_after["raw_equal_bytes"],
        "non_relocation_diffs": len(cmp_before["non_relocation_difference_offsets"]),
        "placed_fields": placed_fields,
        "relocations": remaining_rels,
    }

    summary = {
        "windows": 1,
        "total_bytes": TARGET_SIZE,
        "relocation_qualified_windows": 1,
        "raw_equal_bytes_before": cmp_before["raw_equal_bytes"],
        "raw_equal_bytes_after": cmp_after["raw_equal_bytes"],
        "non_relocation_diffs_total": 0,
        "relocations_placed": len(placed_fields),
        "relocations_remaining": len(remaining_rels),
        "shift8_controls_failed": len(placed_fields),
        "bitflip_controls_failed": 1,
        "reversibility_verified": 1,
        "unlinked_bin_sha256": sha256_bytes(unlinked),
        "placed_bin_sha256": sha256_bytes(bytes(placed)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3918-evm-gas-to-hype-wei-115",
        "issue": 3918,
        "component": "evm",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "source_file": f"{PACKET_REL}/evm_gas_fee.rs",
        "got_witness": UDIVTI3_WITNESS_ID,
        "summary": summary,
        "records": [rec],
    }
    comp_text = json.dumps(doc, indent=2) + "\n"

    if mode in ("check", "double-build"):
        check((PACKET_DIR / "unlinked.bin").read_bytes() == unlinked, "unlinked.bin drift")
        check((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed), "placed.bin drift")
        check((PACKET_DIR / "comparison.json").read_text() == comp_text, "comparison.json drift")
        print(
            json.dumps(
                {"status": "CHECK_PASS", "double_build_verified": double_build_verified, "summary": summary},
                indent=2,
            )
        )
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / "unlinked.bin").write_bytes(unlinked)
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed))
    (PACKET_DIR / "comparison.json").write_text(comp_text)
    print(json.dumps({"status": "BUILT", "summary": summary}, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()
    if args.double_build:
        verify_or_build("double-build")
    elif args.check:
        verify_or_build("check")
    else:
        verify_or_build("build")
