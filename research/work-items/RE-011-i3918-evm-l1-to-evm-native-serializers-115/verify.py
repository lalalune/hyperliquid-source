#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking verification for 6 unmatched node #115 first-party evm L1ToEvmNative FDEs (+2,325 B).

Targets (all previously unmatched, zero overlap with sharded research/byte-windows):
- `l1_to_evm_native_serialize_vec` (474 B x 3 CGUs = 1,422 B):
  - `0x22eae20` (CGU 0), `0x38c1980` (CGU 1), `0x5af76d0` (CGU 2)
  - 6/7 relocations placed zero-peeking per window (18/21 total):
    - `U256::serialize` & `RawVecInner::do_reserve_and_handle` from registered non-`evm` windows
  - 1/7 relocation (`H160::serialize`, no independent non-`evm` witness) kept honestly masked.
- `l1_to_evm_native_serialize_write` (301 B x 3 CGUs = 903 B):
  - `0x22eacf0` (CGU 0), `0x38c1e50` (CGU 1), `0x5af78b0` (CGU 2)
  - 7/8 relocations placed zero-peeking per window (21/24 total):
    - `write_map_len`, `write_array_len`, `write_str`, `U256::serialize` from registered non-`evm` windows
    - `.rodata` key labels `"wei"` (`weiL1ToEvmNative` exact 2-hit scan for CGU 0/1; `weiEvmTxHashEvmB` 1-hit for CGU 2)
      and `"user"` (`userstarPathSome` 1-hit singleton for all 3 CGUs)
  - 1/8 relocation (`H160::serialize`, no independent non-`evm` witness) kept honestly masked.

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
PACKET_REL = "research/work-items/RE-011-i3918-evm-l1-to-evm-native-serializers-115"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

VEC_SPECS = [
    (
        "node115-fp-i3918-evm-l1-to-evm-native-vec-22eae20",
        0x22EAE20,
        "node115-w4-thinlto-vendored-crates-29fe7f0",
        "node115-coll-w12-231e050",
    ),
    (
        "node115-fp-i3918-evm-l1-to-evm-native-vec-38c1980",
        0x38C1980,
        "node115-w4-thinlto-vendored-crates-43c40a0",
        "node115-coll-w12-43bd910",
    ),
    (
        "node115-fp-i3918-evm-l1-to-evm-native-vec-5af76d0",
        0x5AF76D0,
        "node115-w4-thinlto-vendored-crates-4fb2b40",
        "node115-coll-w12-5963a10",
    ),
]

WR_SPECS = [
    (
        "node115-fp-i3918-evm-l1-to-evm-native-write-22eacf0",
        0x22EACF0,
        0,
        "node115-w20-rmp-serde-a-25e7670",
        "node115-w20-rmp-serde-a-25e7940",
        "node115-w20-rmp-serde-a-25e8750",
        "node115-w4-thinlto-vendored-crates-29fe6a0",
    ),
    (
        "node115-fp-i3918-evm-l1-to-evm-native-write-38c1e50",
        0x38C1E50,
        1,
        "node115-w20-rmp-serde-a-3d4f6d0",
        "node115-w20-rmp-serde-a-3d50270",
        "node115-rmp-encode-41c6110",
        "node115-w3-thinlto-vendored-crates-43c43a0",
    ),
    (
        "node115-fp-i3918-evm-l1-to-evm-native-write-5af78b0",
        0x5AF78B0,
        2,
        "node115-rmp-encode-57ce100",
        "node115-rmp-encode-57ceba0",
        "node115-rmp-encode-57cf860",
        "node115-w4-thinlto-vendored-crates-4fb3080",
    ),
]

VEC_SIZE = 474
WR_SIZE = 301


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_all_bytes(buf: bytes, base_va: int, needle: bytes) -> list[int]:
    hits = []
    pos = 0
    while True:
        idx = buf.find(needle, pos)
        if idx < 0:
            break
        hits.append(base_va + idx)
        pos = idx + 1
    return hits


def non_evm_start(by_id: dict, wid: str) -> int:
    check(wid in by_id, f"Missing witness window {wid}")
    w = by_id[wid]
    check(w["component"] != "evm", f"Witness {wid} must not belong to evm")
    return w["start"]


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


def compile_bodies(rustc_cmd: list[str], out_obj: Path) -> tuple[bytes, list[dict], bytes, list[dict]]:
    cmd = rustc_cmd + [
        "--edition=2021",
        "--crate-type=bin",
        "-C",
        "opt-level=3",
        "-C",
        "codegen-units=1",
        "--emit=obj",
        "-o",
        str(out_obj),
        str(PACKET_DIR / "l1_to_evm_native.rs"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    check(proc.returncode == 0, f"rustc failed:\n{proc.stderr}")
    check(proc.stderr.strip() == "", f"Expected 0 compiler warnings, got:\n{proc.stderr}")
    obj = out_obj.read_bytes()
    osecs = sections(obj)

    def extract(sub: str, exp_size: int) -> tuple[bytes, list[dict]]:
        matches = [
            s
            for s in osecs
            if sub in s["name"] and s["name"].startswith(".text.") and s["size"] == exp_size
        ]
        check(len(matches) == 1, f"Expected 1 {sub} ({exp_size}B) section, got {len(matches)}")
        sec = matches[0]
        body = obj[sec["offset"] : sec["offset"] + exp_size]
        rels = []
        for rs in osecs:
            if rs["name"] == ".rela" + sec["name"]:
                for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                    ro, ri, ra = struct.unpack_from("<QQq", obj, off)
                    rels.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
        rels.sort(key=lambda r: r["offset"])
        return body, rels

    vec_body, vec_rels = extract("l1_to_evm_native_serialize_vec", VEC_SIZE)
    wr_body, wr_rels = extract("l1_to_evm_native_serialize_write", WR_SIZE)
    return vec_body, vec_rels, wr_body, wr_rels


def verify_or_build(mode: str) -> None:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]
    tro = secs[".rodata"]
    ro = elf[tro["offset"] : tro["offset"] + tro["size"]]
    ro_va = tro["address"]

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}

    # Verify zero overlap across all 6 target spans.
    all_spans = [(wid, va, VEC_SIZE) for wid, va, _, _ in VEC_SPECS] + [
        (wid, va, WR_SIZE) for wid, va, _, _, _, _, _ in WR_SPECS
    ]
    for wid, va, sz in all_spans:
        ov = [w["id"] for w in bw["windows"] if not (w["start"] == va and w["end"] == va + sz) and not (w["end"] <= va or w["start"] >= va + sz)]
        check(len(ov) == 0, f"{wid} ({hex(va)}) overlaps existing windows: {ov}")

    # Blind .rodata scans for "wei" and "user" key labels.
    wei_01 = find_all_bytes(ro, ro_va, b"weiL1ToEvmNative")
    check(len(wei_01) == 2, f"Expected 2 hits for weiL1ToEvmNative, got {wei_01}")
    wei_2 = find_all_bytes(ro, ro_va, b"weiEvmTxHashEvmB")
    check(len(wei_2) == 1, f"Expected 1 hit for weiEvmTxHashEvmB, got {wei_2}")
    wei_vas = [wei_01[0], wei_01[1], wei_2[0]]

    user_hits = find_all_bytes(ro, ro_va, b"userstarPathSome")
    check(len(user_hits) == 1, f"Expected 1 hit for userstarPathSome, got {user_hits}")
    user_va = user_hits[0]

    double_build_verified = False
    if mode in ("build", "double-build"):
        rustc_cmd = find_rustc_195()
        with tempfile.TemporaryDirectory() as td:
            vec_body, vec_rels, wr_body, wr_rels = compile_bodies(rustc_cmd, Path(td) / "a.o")
            if mode == "double-build":
                vb2, vr2, wb2, wr2 = compile_bodies(rustc_cmd, Path(td) / "b.o")
                check(
                    vec_body == vb2 and vec_rels == vr2 and wr_body == wb2 and wr_rels == wr2,
                    "Double-build non-determinism detected",
                )
                double_build_verified = True
    else:
        cur = json.loads((PACKET_DIR / "comparison.json").read_text())
        uall = (PACKET_DIR / "unlinked.bin").read_bytes()
        r0 = cur["records"][0]
        r3 = cur["records"][3]
        vec_body = uall[r0["unlinked_offset"] : r0["unlinked_offset"] + VEC_SIZE]
        wr_body = uall[r3["unlinked_offset"] : r3["unlinked_offset"] + WR_SIZE]
        vec_rels = sorted(
            [
                {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
                for f in r0["placed_fields"] + r0["relocations"]
            ],
            key=lambda r: r["offset"],
        )
        wr_rels = sorted(
            [
                {"offset": f["offset"], "width": f["width"], "kind": f["kind"], "addend": f["addend"]}
                for f in r3["placed_fields"] + r3["relocations"]
            ],
            key=lambda r: r["offset"],
        )

    check(len(vec_body) == VEC_SIZE and len(vec_rels) == 7, f"Unexpected vec shape: {len(vec_body)}/{len(vec_rels)}")
    check(len(wr_body) == WR_SIZE and len(wr_rels) == 8, f"Unexpected wr shape: {len(wr_body)}/{len(wr_rels)}")

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []
    total_placed = 0
    total_remaining = 0
    total_shift8 = 0

    def process_window(
        wid: str,
        symbol: str,
        s: int,
        sz: int,
        ubody: bytes,
        rels: list[dict],
        placements: dict[int, tuple[int, str]],
    ) -> None:
        nonlocal total_placed, total_remaining, total_shift8
        tbody = elf[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (s + sz - ttext["address"])]
        cmp_before = compare(ubody, tbody, rels)
        check(
            cmp_before["relocation_qualified"],
            f"Unlinked failed relocation_qualified for {wid}: nd={cmp_before['non_relocation_difference_offsets'][:10]}",
        )

        placed = bytearray(ubody)
        placed_fields = []
        remaining_rels = []
        orig_slots = []
        for idx, r in enumerate(rels):
            if idx in placements:
                dest, basis = placements[idx]
                off = r["offset"]
                orig_slots.append((off, bytes(placed[off : off + 4])))
                disp = dest + r["addend"] - (s + off)
                struct.pack_into("<i", placed, off, disp)
                placed_fields.append({**r, "destination": dest, "basis": basis})
            else:
                remaining_rels.append(r)

        cmp_after = compare(bytes(placed), tbody, remaining_rels)
        check(cmp_after["relocation_qualified"], f"Placed body failed relocation_qualified for {wid}")
        check(len(cmp_after["non_relocation_difference_offsets"]) == 0, f"Non-reloc diffs after placement for {wid}")

        # Reversibility control.
        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off : off + 4] = orig4
        check(bytes(reverted) == ubody, f"Reversibility failed for {wid}")

        # Negative controls: +8 shift on every placed slot + 1-bit flip on byte 0.
        for f in placed_fields:
            off = f["offset"]
            bad8 = bytearray(placed)
            struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (s + off))
            check(not compare(bytes(bad8), tbody, remaining_rels)["relocation_qualified"], f"+8 shift failed for {wid}")
            total_shift8 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(not compare(bytes(flipped), tbody, remaining_rels)["relocation_qualified"], f"1-bit flip failed for {wid}")

        uoff = len(unlinked_buf)
        unlinked_buf.extend(ubody)
        poff = len(placed_buf)
        placed_buf.extend(placed)

        total_placed += len(placed_fields)
        total_remaining += len(remaining_rels)

        records.append({
            "id": wid,
            "component": "evm",
            "symbol": symbol,
            "start_va": hex(s),
            "end_va": hex(s + sz),
            "start": s,
            "end": s + sz,
            "size": sz,
            "unlinked_offset": uoff,
            "placed_offset": poff,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_body_sha256": sha256_bytes(ubody),
            "placed_body_sha256": sha256_bytes(bytes(placed)),
            "source_offset": poff,
            "source_body_sha256": sha256_bytes(bytes(placed)),
            "raw_equal_before": cmp_before["raw_equal_bytes"],
            "raw_equal_after": cmp_after["raw_equal_bytes"],
            "non_relocation_diffs": len(cmp_before["non_relocation_difference_offsets"]),
            "placed_fields": placed_fields,
            "relocations": remaining_rels,
        })

    # 3 CGU copies of 474B Vec<u8> serializer: rel[0]=U256::ser, rel[1]=H160::ser (open), rel[2..6]=grow_amortized.
    for wid, s, u256_wid, grow_wid in VEC_SPECS:
        u256_va = non_evm_start(by_id, u256_wid)
        grow_va = non_evm_start(by_id, grow_wid)
        placements = {
            0: (u256_va, f"registered_window:{u256_wid}:U256_serialize_vec"),
            2: (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
            3: (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
            4: (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
            5: (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
            6: (grow_va, f"registered_window:{grow_wid}:RawVecInner_do_reserve_and_handle"),
        }
        process_window(wid, "l1_to_evm_native_serialize_vec", s, VEC_SIZE, vec_body, vec_rels, placements)

    # 3 CGU copies of 301B Write serializer:
    # rel[0]=write_map_len, rel[1]=write_array_len, rel[2]="wei", rel[3]=write_str,
    # rel[4]=U256::ser, rel[5]="user", rel[6]=write_str, rel[7]=H160::ser (open).
    for wid, s, cgu_idx, map_wid, arr_wid, str_wid, u256_wid in WR_SPECS:
        map_va = non_evm_start(by_id, map_wid)
        arr_va = non_evm_start(by_id, arr_wid)
        str_va = non_evm_start(by_id, str_wid)
        u256_va = non_evm_start(by_id, u256_wid)
        wei_basis = (
            f"rodata_2hit:weiL1ToEvmNative[{cgu_idx}]" if cgu_idx < 2 else "rodata_singleton:weiEvmTxHashEvmB"
        )
        placements = {
            0: (map_va, f"registered_window:{map_wid}:write_map_len"),
            1: (arr_va, f"registered_window:{arr_wid}:write_array_len"),
            2: (wei_vas[cgu_idx], wei_basis),
            3: (str_va, f"registered_window:{str_wid}:write_str"),
            4: (u256_va, f"registered_window:{u256_wid}:U256_serialize_write"),
            5: (user_va, "rodata_singleton:userstarPathSome"),
            6: (str_va, f"registered_window:{str_wid}:write_str"),
        }
        process_window(wid, "l1_to_evm_native_serialize_write", s, WR_SIZE, wr_body, wr_rels, placements)

    summary = {
        "windows": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "relocation_qualified_windows": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "non_relocation_diffs_total": 0,
        "relocations_placed": total_placed,
        "relocations_remaining": total_remaining,
        "shift8_controls_failed": total_shift8,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "unlinked_bin_sha256": sha256_bytes(bytes(unlinked_buf)),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3918-evm-l1-to-evm-native-serializers-115",
        "issue": 3918,
        "component": "evm",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "source_file": f"{PACKET_REL}/l1_to_evm_native.rs",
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
