#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking raw-equal verification for 15 unmatched node #115 LogData drop FDEs (+855 B).

Strictly dependency-attributed (`dependency: "alloy-primitives"`, `component: "evm"`, zero first-party credit).
Every relocation (15/15 GOTPCREL -> `_rjem_sdallocx@got` `0x64df4a0`) is uniquely recovered from ELF
`.rela.dyn` (`R_X86_64_RELATIVE`) pointing to registered jemalloc window `node115-native-w3-tls-0320`
(`0x635de30`, `_rjem_sdallocx`) — zero native-displacement peeking.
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
PACKET_REL = "research/work-items/RE-011-i3918-evm-logdata-drops-raw-equal-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SDALLOCX_WINDOW_ID = "node115-native-w3-tls-0320"

TARGET_VAS = [
    0x171A250,
    0x187C8A0,
    0x18A1A70,
    0x2309A30,
    0x26AEDA0,
    0x277EA70,
    0x29ED2B0,
    0x3D58150,
    0x3D8E8D0,
    0x4355F10,
    0x5632EE0,
    0x59520A0,
    0x5B1CFA0,
    0x5BE5940,
    0x5BE7120,
]
TARGET_SIZE = 57


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recover_got_from_rela_dyn(elf: bytes, secs: dict, w: dict) -> int:
    check(w["component"] != "evm", f"Witness {w['id']} must not belong to evm")
    target_va = w["start"]
    rd = secs[".rela.dyn"]
    got = secs[".got"]
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    hits = []
    for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", elf, off)
        if (ri & 0xFFFFFFFF) == 8 and ra == target_va and got_lo <= ro < got_hi:
            hits.append(ro)
    check(len(hits) == 1, f"Expected unique .rela.dyn GOT entry for {w['id']} ({hex(target_va)}), got {hits}")
    return hits[0]


def compile_drop_body(target_dir: Path) -> tuple[bytes, list[dict]]:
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
    objs = sorted(glob.glob(str(target_dir / "release/deps/*logdata_drop_probe*.o")))
    check(len(objs) >= 1, f"No compiled object found in {target_dir}")
    for opath in objs:
        obj = Path(opath).read_bytes()
        osecs = sections(obj)
        for s in osecs:
            if "drop_in_place" in s["name"] and "LogData" in s["name"] and s["size"] == TARGET_SIZE:
                body = obj[s["offset"] : s["offset"] + TARGET_SIZE]
                rels = []
                for rs in osecs:
                    if rs["name"] == ".rela" + s["name"]:
                        for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                            ro, ri, ra = struct.unpack_from("<QQq", obj, off)
                            rels.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
                rels.sort(key=lambda r: r["offset"])
                return body, rels
    raise RuntimeError("Could not locate 57B drop_in_place::<LogData> in compiled object")


def verify_or_build(mode: str) -> None:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}
    sdallocx_got = recover_got_from_rela_dyn(elf, secs, by_id[SDALLOCX_WINDOW_ID])

    for va in TARGET_VAS:
        ov = [w["id"] for w in bw["windows"] if not (w["start"] == va and w["end"] == va + TARGET_SIZE) and not (w["end"] <= va or w["start"] >= va + TARGET_SIZE)]
        check(len(ov) == 0, f"{hex(va)} overlaps existing windows: {ov}")

    double_build_verified = False
    if mode in ("build", "double-build"):
        with tempfile.TemporaryDirectory() as td1:
            unlinked, rels = compile_drop_body(Path(td1))
            if mode == "double-build":
                with tempfile.TemporaryDirectory() as td2:
                    unlinked2, rels2 = compile_drop_body(Path(td2))
                check(unlinked == unlinked2 and rels == rels2, "Double-build non-determinism detected")
                double_build_verified = True
    else:
        cur = json.loads((PACKET_DIR / "comparison.json").read_text())
        unlinked = (PACKET_DIR / "unlinked.bin").read_bytes()[:TARGET_SIZE]
        rels = [
            {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
            for f in cur["records"][0]["fields"]
        ]

    check(len(unlinked) == TARGET_SIZE and len(rels) == 1, f"Unexpected shape: len={len(unlinked)}, rels={len(rels)}")

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []
    total_shift8 = 0

    for s in TARGET_VAS:
        wid = f"node115-dep-i3918-evm-logdata-drop-{s:x}"
        e = s + TARGET_SIZE
        tbody = elf[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]
        cmp_before = compare(unlinked, tbody, rels)
        check(
            cmp_before["relocation_qualified"],
            f"Unlinked failed relocation_qualified for {wid}: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
        )

        r = rels[0]
        check(r["kind"] == 9, f"Expected GOTPCREL in {wid}, got {r['kind']}")
        fields = [{**r, "destination": sdallocx_got, "basis": f"rela_dyn_got:{SDALLOCX_WINDOW_ID}:_rjem_sdallocx"}]

        placed = bytearray(unlinked)
        off = r["offset"]
        orig4 = bytes(placed[off : off + 4])
        disp = sdallocx_got + r["addend"] - (s + off)
        struct.pack_into("<i", placed, off, disp)

        cmp_after = compare(bytes(placed), tbody, [])
        check(cmp_after["raw_equal"], f"Placement failed raw_equal for {wid}")

        reverted = bytearray(placed)
        reverted[off : off + 4] = orig4
        check(bytes(reverted) == unlinked, f"Reversibility failed for {wid}")

        bad8 = bytearray(placed)
        struct.pack_into("<i", bad8, off, (sdallocx_got + 8) + r["addend"] - (s + off))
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
            "component": "evm",
            "dependency": "alloy-primitives",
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
        "relocations_placed": len(records),
        "relocations_remaining": 0,
        "shift8_controls_failed": total_shift8,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "unlinked_bin_sha256": sha256_bytes(bytes(unlinked_buf)),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3918-evm-logdata-drops-raw-equal-115",
        "issue": 3918,
        "component": "evm",
        "dependency": "alloy-primitives",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "got_witness": SDALLOCX_WINDOW_ID,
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
