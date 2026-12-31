#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking raw-equal verification for 7 unmatched node #115 serde_json serialize_f64 FDEs (+1,610 B).

Strictly dependency-attributed (`dependency: "serde_json"`, `component: "evm-rpc"`, zero first-party credit).
Every relocation (28/28 across 7 CGUs) is resolved with zero target `.text` peeking:
- `zmij::Buffer::format_finite@got` (`0x64e13d0`): unique ELF `.rela.dyn` entry for registered
  `node115-w3-thinlto-vendored-crates-5d0e4c0` (`0x5d0e4c0`).
- `memcpy@got` (`0x64df508`): ELF `.rela.dyn` + `.dynsym` + `.dynstr` GLOB_DAT entry for `memcpy`.
- `RawVecInner::do_reserve_and_handle` (x2 per window): registered `foundation` `node115-coll-w12-*` windows.

Cross-host deterministic (zero runtime version fields in comparison.json) and `-O`-safe.
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ZMIJ_WID = "node115-w3-thinlto-vendored-crates-5d0e4c0"
TARGET_SIZE = 230

SPECS = [
    (0x1703950, "node115-coll-w12-16e0cd0"),
    (0x2762880, "node115-coll-w12-231e050"),
    (0x2774670, "node115-coll-w12-231e050"),
    (0x36A4070, "node115-coll-w12-43bd910"),
    (0x4774EB0, "node115-coll-w12-4787e90"),
    (0x5495080, "node115-coll-w12-5963a10"),
    (0x56187A0, "node115-coll-w12-5963a10"),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recover_got_from_rela_dyn(elf: bytes, secs: dict, w: dict) -> int:
    check(w["component"] != "evm-rpc", f"Witness {w['id']} must not belong to evm-rpc")
    target_va = w["start"]
    rd = secs[".rela.dyn"]
    got = secs[".got"]
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    hits = []
    for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", elf, off)
        if (ri & 0xFFFFFFFF) == 8 and ra == target_va and got_lo <= ro < got_hi:
            hits.append(ro)
    check(len(hits) == 1, f"Expected unique .rela.dyn GOT entry for {w['id']}, got {hits}")
    return hits[0]


def recover_got_symbol(elf: bytes, secs: dict, sym_name: str) -> int:
    rd, dsym, dstr = secs[".rela.dyn"], secs[".dynsym"], secs[".dynstr"]
    hits = []
    for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
        ro, ri, _ = struct.unpack_from("<QQq", elf, off)
        if (ri & 0xFFFFFFFF) == 6:
            sym_idx = ri >> 32
            st_name = struct.unpack_from("<I", elf, dsym["offset"] + sym_idx * 24)[0]
            end = elf.find(b"\x00", dstr["offset"] + st_name)
            name = elf[dstr["offset"] + st_name : end].decode("ascii", "ignore")
            if name == sym_name:
                hits.append(ro)
    check(len(hits) == 1, f"Expected unique .rela.dyn GLOB_DAT entry for {sym_name}, got {hits}")
    return hits[0]


def non_rpc_start(by_id: dict, wid: str) -> int:
    check(wid in by_id, f"Missing witness {wid}")
    w = by_id[wid]
    check(w["component"] != "evm-rpc", f"Witness {wid} must not belong to evm-rpc")
    return w["start"]


def compile_body(target_dir: Path) -> tuple[bytes, list[dict]]:
    cargo = shutil.which("cargo") or "/usr/local/cargo/bin/cargo"
    env = os.environ.copy()
    env.setdefault("CARGO_HOME", "/srv/cargo")
    env.setdefault("RUSTUP_HOME", "/usr/local/rustup")
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        cargo,
        "+1.95.0",
        "rustc",
        "--manifest-path",
        str(PACKET_DIR / "Cargo.toml"),
        "--release",
        "--offline",
        "--locked",
        "--",
        "--emit=obj",
        "-C",
        "lto=off",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
    check(proc.returncode == 0, f"cargo rustc failed:\n{proc.stderr}")
    objs = sorted(glob.glob(str(target_dir / "release/deps/node115_evm_rpc_serde_json_f64_probe-*.o")))
    check(len(objs) == 1, f"Expected 1 compiled object in {target_dir}, got {len(objs)}")
    obj = Path(objs[0]).read_bytes()
    osecs = sections(obj)
    ms = [
        s
        for s in osecs
        if "ser_f64_vec" in s["name"] and s["name"].startswith(".text.") and s["size"] == TARGET_SIZE
    ]
    check(len(ms) == 1, f"Expected 1 ser_f64_vec ({TARGET_SIZE}B) section, got {len(ms)}")
    sec = ms[0]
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

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}

    zmij_got = recover_got_from_rela_dyn(elf, secs, by_id[ZMIJ_WID])
    memcpy_got = recover_got_symbol(elf, secs, "memcpy")

    for va, _ in SPECS:
        ov = [w["id"] for w in bw["windows"] if not (w["start"] == va and w["end"] == va + TARGET_SIZE) and not (w["end"] <= va or w["start"] >= va + TARGET_SIZE)]
        check(len(ov) == 0, f"{hex(va)} overlaps existing windows: {ov}")

    double_build_verified = False
    if mode in ("build", "double-build"):
        with tempfile.TemporaryDirectory() as td1:
            unlinked, rels = compile_body(Path(td1))
            if mode == "double-build":
                with tempfile.TemporaryDirectory() as td2:
                    unlinked2, rels2 = compile_body(Path(td2))
                check(unlinked == unlinked2 and rels == rels2, "Double-build non-determinism detected")
                double_build_verified = True
    else:
        cur = json.loads((PACKET_DIR / "comparison.json").read_text())
        unlinked = (PACKET_DIR / "unlinked.bin").read_bytes()[:TARGET_SIZE]
        rels = [
            {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
            for f in cur["records"][0]["fields"]
        ]

    check(len(unlinked) == TARGET_SIZE and len(rels) == 4, f"Unexpected shape: {len(unlinked)}/{len(rels)}")

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []
    total_shift8 = 0

    for s, grow_wid in SPECS:
        wid = f"node115-dep-i3922-evm-rpc-serde-json-f64-{s:x}"
        e = s + TARGET_SIZE
        tbody = elf[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]
        cmp_before = compare(unlinked, tbody, rels)
        check(
            cmp_before["relocation_qualified"],
            f"Unlinked failed relocation_qualified for {wid}: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
        )

        grow_va = non_rpc_start(by_id, grow_wid)
        dests = [
            (zmij_got, f"rela_dyn_got:{ZMIJ_WID}:zmij_format_finite"),
            (memcpy_got, "elf_rela_dyn_glob_dat:memcpy"),
            (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
            (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
        ]

        placed = bytearray(unlinked)
        fields = []
        orig_slots = []
        for r, (dest, basis) in zip(rels, dests):
            off = r["offset"]
            orig_slots.append((off, bytes(placed[off : off + 4])))
            disp = dest + r["addend"] - (s + off)
            struct.pack_into("<i", placed, off, disp)
            fields.append({**r, "destination": dest, "basis": basis})

        cmp_after = compare(bytes(placed), tbody, [])
        check(cmp_after["raw_equal"], f"Placement failed raw_equal for {wid}")

        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off : off + 4] = orig4
        check(bytes(reverted) == unlinked, f"Reversibility failed for {wid}")

        for f in fields:
            off = f["offset"]
            bad8 = bytearray(placed)
            struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (s + off))
            check(bytes(bad8) != tbody, f"+8 shift control failed for {wid}")
            total_shift8 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(bytes(flipped) != tbody, f"1-bit flip control failed for {wid}")

        uoff = len(unlinked_buf)
        unlinked_buf.extend(unlinked)
        poff = len(placed_buf)
        placed_buf.extend(placed)

        records.append({
            "id": wid,
            "component": "evm-rpc",
            "dependency": "serde_json",
            "start_va": hex(s),
            "end_va": hex(e),
            "start": s,
            "end": e,
            "size": TARGET_SIZE,
            "unlinked_offset": uoff,
            "placed_offset": poff,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_body_sha256": sha256_bytes(unlinked),
            "placed_body_sha256": sha256_bytes(bytes(placed)),
            "source_offset": poff,
            "source_body_sha256": sha256_bytes(bytes(placed)),
            "raw_equal_before": cmp_before["raw_equal_bytes"],
            "raw_equal_after": cmp_after["raw_equal_bytes"],
            "non_relocation_diffs": len(cmp_before["non_relocation_difference_offsets"]),
            "fields": fields,
            "relocations": [],
        })

    summary = {
        "windows": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "raw_equal_windows_after": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "non_relocation_diffs_total": 0,
        "relocations_placed": sum(len(r["fields"]) for r in records),
        "relocations_remaining": 0,
        "shift8_controls_failed": total_shift8,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "unlinked_bin_sha256": sha256_bytes(bytes(unlinked_buf)),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115",
        "issue": 3922,
        "component": "evm-rpc",
        "dependency": "serde_json",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "summary": summary,
        "records": records,
    }
    comp_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"

    if mode in ("check", "double-build"):
        check((PACKET_DIR / "unlinked.bin").read_bytes() == bytes(unlinked_buf), "unlinked.bin drift")
        check((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed_buf), "placed.bin drift")
        check((PACKET_DIR / "comparison.json").read_text() == comp_text, "comparison.json drift")
        print(
            json.dumps(
                {"status": "CHECK_PASS", "double_build_verified": double_build_verified, "summary": summary},
                indent=2,
             sort_keys=True)
        )
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / "unlinked.bin").write_bytes(bytes(unlinked_buf))
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed_buf))
    (PACKET_DIR / "comparison.json").write_text(comp_text)
    print(json.dumps({"status": "BUILT", "summary": summary}, indent=2, sort_keys=True))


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
