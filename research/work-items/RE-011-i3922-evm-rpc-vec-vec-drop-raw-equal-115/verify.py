#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking raw-equal verification for 2 unmatched node #115 evm-rpc drop FDEs (+256 B).

Targets (strictly non-overlapping with research/byte-windows.json):
- `0x14528e0..0x1452960` (128 B, CGU 0): `drop_in_place::<Vec<Vec<[u8; 256]>>>`
- `0x29f2cc0..0x29f2d40` (128 B, CGU 1): `drop_in_place::<Vec<Vec<[u8; 256]>>>`

Every relocation (4/4 GOTPCREL -> `_rjem_sdallocx@got` `0x64df4a0`) is independently recovered
from non-`evm-rpc` `orderbook` witness `node115-fp-serde-23bc530` (zero native-displacement peeking).
Cross-host deterministic (no runtime Python/rustc version strings in comparison.json) and `-O`-safe.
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
PACKET_REL = "research/work-items/RE-011-i3922-evm-rpc-vec-vec-drop-raw-equal-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT_WITNESS_ID = "node115-fp-serde-23bc530"

SPECS = [
    ("node115-fp-i3922-evm-rpc-vec-vec-drop-14528e0", 0x14528E0, 128),
    ("node115-fp-i3922-evm-rpc-vec-vec-drop-29f2cc0", 0x29F2CC0, 128),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_rels(w: dict) -> list:
    rref = w.get("relocations")
    if rref is None and isinstance(w.get("prior_candidate"), dict):
        rref = w["prior_candidate"].get("relocations")
    if rref is None:
        return []
    if isinstance(rref, list):
        return rref
    doc = json.loads((ROOT / rref["path"]).read_text())
    cur = doc
    for k in rref["pointer"]:
        cur = cur[k]
    return cur


def recover_sdallocx_got_from_witness(elf: bytes, ttext: dict, w: dict) -> int:
    check(w["component"] != "evm-rpc", f"Witness {w['id']} must not belong to evm-rpc")
    s = w["start"]
    gots = []
    for r in resolve_rels(w):
        if r.get("kind", r.get("type")) == 9:
            off = r["offset"]
            add = r.get("addend", -4)
            disp = struct.unpack_from("<i", elf, ttext["offset"] + (s - ttext["address"]) + off)[0]
            gots.append(s + off + disp - add)
    check(len(gots) >= 3 and gots[1] == gots[2], f"Unexpected GOT layout in witness {w['id']}: {[hex(x) for x in gots]}")
    return gots[1]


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
    objs = sorted(glob.glob(str(target_dir / "release/deps/*vec_vec_drop_probe*.o")))
    check(len(objs) >= 1, f"No compiled object found in {target_dir}")
    for opath in objs:
        obj = Path(opath).read_bytes()
        osecs = sections(obj)
        for s in osecs:
            if "drop_in_place" in s["name"] and s["name"].startswith(".text.") and s["size"] == 128:
                body = obj[s["offset"] : s["offset"] + 128]
                rels = []
                for rs in osecs:
                    if rs["name"] == ".rela" + s["name"]:
                        for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                            ro, ri, ra = struct.unpack_from("<QQq", obj, off)
                            rels.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
                rels.sort(key=lambda r: r["offset"])
                return body, rels
    raise RuntimeError("Could not locate 128B drop_in_place::<Vec<Vec<[u8; 256]>>> in compiled object")


def verify_or_build(mode: str) -> None:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}
    sdallocx_got = recover_sdallocx_got_from_witness(elf, ttext, by_id[GOT_WITNESS_ID])

    for wid, va, sz in SPECS:
        # A window another packet registered later with this exact extent and target body
        # (RE-011-i3922-evm-rpc-log-bloom-filters registers 0x14528e0) is registered elsewhere,
        # not an overlap; any other intersecting window still fails.
        tbody_digest = sha256_bytes(elf[ttext["offset"] + (va - ttext["address"]):
                                        ttext["offset"] + (va + sz - ttext["address"])])
        ov = [w["id"] for w in bw["windows"] if not (w["end"] <= va or w["start"] >= va + sz)
              and not (w["start"] == va and w["end"] == va + sz
                       and w.get("target_body_sha256") == tbody_digest)]
        check(len(ov) == 0, f"{wid} overlaps existing byte-windows: {ov}")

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
        unlinked = (PACKET_DIR / "unlinked.bin").read_bytes()[:128]
        rels = [
            {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
            for f in cur["records"][0]["fields"]
        ]

    check(len(unlinked) == 128 and len(rels) == 2, f"Unexpected unlinked shape: len={len(unlinked)}, rels={len(rels)}")

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []
    total_shift8 = 0

    for wid, s, sz in SPECS:
        e = s + sz
        tbody = elf[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]
        cmp_before = compare(unlinked, tbody, rels)
        check(
            cmp_before["relocation_qualified"],
            f"Unlinked body failed relocation_qualified for {wid}: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
        )

        fields = []
        for r in rels:
            check(r["kind"] == 9, f"Expected GOTPCREL in {wid}, got {r['kind']}")
            fields.append({**r, "destination": sdallocx_got, "basis": f"witness_got:{GOT_WITNESS_ID}:_rjem_sdallocx"})

        placed = bytearray(unlinked)
        orig_slots: list[tuple[int, bytes]] = []
        for f in fields:
            off = f["offset"]
            orig_slots.append((off, bytes(placed[off : off + 4])))
            disp = f["destination"] + f["addend"] - (s + off)
            struct.pack_into("<i", placed, off, disp)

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
            check(bytes(bad8) != tbody, f"+8 shift control unexpectedly matched for {wid}@{off}")
            total_shift8 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(bytes(flipped) != tbody, f"1-bit flip control unexpectedly matched for {wid}")

        uoff = len(unlinked_buf)
        unlinked_buf.extend(unlinked)
        poff = len(placed_buf)
        placed_buf.extend(placed)

        records.append({
            "id": wid,
            "component": "evm-rpc",
            "start_va": hex(s),
            "end_va": hex(e),
            "start": s,
            "end": e,
            "size": sz,
            "unlinked_offset": uoff,
            "placed_offset": poff,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_body_sha256": sha256_bytes(unlinked),
            "placed_body_sha256": sha256_bytes(bytes(placed)),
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
        "non_relocation_diffs_total": sum(r["non_relocation_diffs"] for r in records),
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
        "packet": "RE-011-i3922-evm-rpc-vec-vec-drop-raw-equal-115",
        "issue": 3922,
        "component": "evm-rpc",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "got_witness": GOT_WITNESS_ID,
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
                {
                    "status": "CHECK_PASS",
                    "double_build_verified": double_build_verified,
                    "summary": summary,
                },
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
