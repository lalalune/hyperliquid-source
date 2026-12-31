#!/usr/bin/env python3
"""Clean-room rebuild & zero-peeking raw-equal verification for 6 previously uncompared
node #115 `bridge` (#3917) FDEs (+3,355 B, 100.00% raw-equal, 15/15 relocations placed).

Targets (all previously uncompared, zero overlap with sharded research/byte-windows registry):
1. `0x4d38b00..0x4d38c10` (272 B, 1 GOTPCREL -> `memcmp@got`):
   `BTreeMap<BridgeReqKey, [u64; 8]>` linear node search (`alloc::collections::btree::search`)
2. `0x57facc0..0x57fadf7` (311 B, 1 GOTPCREL -> `memcmp@got`, 2 PLT32 -> intra-packet `0x57e5d80`):
   `VecDeque<(EthEventId, [u64; 9])>::binary_search_by`
3. `0x57e5d80..0x57e5f38` (440 B, 2 GOTPCREL -> `memcmp@got`):
   `slice::binary_search_by` on `[(EthEventId, [u64; 9])]`
4. `0x514e940..0x514ec38` (760 B, 1 GOTPCREL -> `memcmp@got`, 1 PLT32 -> `node115-coll-w12-4d33d30`):
   `BTreeMap<[u8; 20], [u64; 4]>::retain` `ExtractIf::next` (copy 1)
5. `0x514ec40..0x514ef38` (760 B, 1 GOTPCREL -> `memcmp@got`, 1 PLT32 -> `node115-coll-w12-4d33d30`):
   `BTreeMap<[u8; 20], [u64; 4]>::retain` `ExtractIf::next` (copy 2)
6. `0x57f96f0..0x57f9a1c` (812 B, 5 GOTPCREL -> `memcmp@got`):
   `VecDeque<(BridgeReqKey, [u64; 8])>::binary_search_by`

Cross-host deterministic (no runtime Python/rustc version metadata in comparison.json),
shard-safe (`byte_progress.load_registry(ROOT)`), and `-O`-safe.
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
PACKET_REL = "research/work-items/RE-011-i3917-bridge-fde-wave1"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REMOVE_KV_WINDOW_ID = "node115-coll-w12-4d33d30"

# (window_id, match_substring, va, size)
SPECS = [
    ("node115-fp-i3917-bridge-btree-search-linear-4d38b00", "btree6search", 0x4D38B00, 272),
    ("node115-fp-i3917-bridge-vd-bsearch-eth-57facc0", "VecDeque$LT$T$C$A$GT$16binary_search_by", 0x57FACC0, 311),
    ("node115-fp-i3917-bridge-slice-bsearch-eth-57e5d80", "slice29_$LT$impl$u20$$u5b$T$u5d$$GT$16binary_search_by", 0x57E5D80, 440),
    ("node115-fp-i3917-bridge-extract-if-next-514e940", "ExtractIf", 0x514E940, 760),
    ("node115-fp-i3917-bridge-extract-if-next-514ec40", "ExtractIf", 0x514EC40, 760),
    ("node115-fp-i3917-bridge-vd-bsearch-req-57f96f0", "VecDeque$LT$T$C$A$GT$16binary_search_by", 0x57F96F0, 812),
]

RUSTC_FLAGS = [
    "--edition=2021",
    "--crate-type=bin",
    "-C", "opt-level=3",
    "-C", "overflow-checks=yes",
    "-C", "lto=thin",
    "-C", "codegen-units=16",
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    raise RuntimeError("rustc 1.95.0 not found on host")


def resolve_got_symbol(elf: bytes, secs: dict, sym_name: str) -> int:
    trd, tdys, tdyn = secs[".rela.dyn"], secs[".dynsym"], secs[".dynstr"]
    dynstr = elf[tdyn["offset"] : tdyn["offset"] + tdyn["size"]]
    hits = []
    for off in range(trd["offset"], trd["offset"] + trd["size"], 24):
        r_offset, r_info, _ = struct.unpack_from("<QQq", elf, off)
        sym_idx = r_info >> 32
        if sym_idx:
            st_name = struct.unpack_from("<I", elf, tdys["offset"] + sym_idx * 24)[0]
            end = dynstr.index(b"\x00", st_name)
            if dynstr[st_name:end].decode("ascii", "replace") == sym_name:
                hits.append(r_offset)
    check(len(hits) == 1, f"Expected 1 .rela.dyn GOT slot for {sym_name}, got {[hex(x) for x in hits]}")
    return hits[0]


def compile_and_extract(rustc_cmd: list[str]) -> dict[str, tuple[bytes, list[dict]]]:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        cmd = rustc_cmd + RUSTC_FLAGS + ["--emit=obj", "--out-dir", str(tdp), str(PACKET_DIR / "bridge_wave1.rs")]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        check(proc.returncode == 0, f"rustc failed:\n{proc.stderr}")
        check(proc.stderr.strip() == "", f"Expected zero warnings, got:\n{proc.stderr}")

        # Collect all .text.* sections across ThinLTO CGUs keyed by (size, symbol_match)
        candidates: list[tuple[int, str, bytes, list[dict]]] = []
        for obj in sorted(tdp.glob("*.o")):
            ob = obj.read_bytes()
            osecs = sections(ob)
            sym_sec = next((s for s in osecs if s["name"] == ".symtab"), None)
            str_sec = next((s for s in osecs if s["name"] == ".strtab"), None)
            check(sym_sec is not None and str_sec is not None, f"Missing symtab/strtab in {obj.name}")
            strtab = ob[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
            for s in osecs:
                if not s["name"].startswith(".text.") or s["size"] == 0:
                    continue
                body = ob[s["offset"] : s["offset"] + s["size"]]
                rels = []
                rname = ".rela" + s["name"]
                for rsec in osecs:
                    if rsec["name"] == rname:
                        for off in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
                            ro, ri, ra = struct.unpack_from("<QQq", ob, off)
                            sym_idx = ri >> 32
                            kind = ri & 0xFFFFFFFF
                            st_name = struct.unpack_from("<I", ob, sym_sec["offset"] + sym_idx * 24)[0]
                            end = strtab.index(b"\x00", st_name)
                            sname = strtab[st_name:end].decode("ascii", "replace")
                            rels.append({"offset": ro, "width": 4, "kind": kind, "addend": ra, "symbol": sname})
                rels.sort(key=lambda r: r["offset"])
                candidates.append((s["size"], s["name"], body, rels))

        extracted: dict[str, tuple[bytes, list[dict]]] = {}
        for wid, substr, _va, sz in SPECS:
            matches = [(name, body, rels) for (csz, name, body, rels) in candidates if csz == sz and substr in name]
            check(len(matches) >= 1, f"No compiled section matching {wid} ({sz} B, {substr})")
            # Verify all duplicates (e.g. two ExtractIf copies) are byte-identical
            first_body, first_rels = matches[0][1], matches[0][2]
            for _, obody, orels in matches[1:]:
                check(obody == first_body, f"Duplicate sections for {wid} differ in body bytes")
                check(
                    [(r["offset"], r["kind"], r["addend"]) for r in orels]
                    == [(r["offset"], r["kind"], r["addend"]) for r in first_rels],
                    f"Duplicate sections for {wid} differ in relocations",
                )
            extracted[wid] = (first_body, first_rels)
        return extracted


def place_relocations(va: int, body: bytes, rels: list[dict], memcmp_got: int, remove_kv_va: int) -> tuple[bytes, list[dict]]:
    buf = bytearray(body)
    placements = []
    for r in rels:
        off, kind, addend, sym = r["offset"], r["kind"], r["addend"], r["symbol"]
        if kind == 9 and sym == "memcmp":
            target_va = memcmp_got
            source_rule = "elf_rela_dyn_got:memcmp"
        elif kind == 4 and "binary_search_by" in sym:
            target_va = 0x57E5D80
            source_rule = "intra_packet_match:node115-fp-i3917-bridge-slice-bsearch-eth-57e5d80"
        elif kind == 4 and "remove_kv_tracking" in sym:
            target_va = remove_kv_va
            source_rule = f"registry_witness:{REMOVE_KV_WINDOW_ID}"
        else:
            raise RuntimeError(f"Unexpected relocation in {va:#x}: {r}")
        disp = target_va + addend - (va + off)
        check(-(1 << 31) <= disp < (1 << 31), f"Displacement overflow at {va + off:#x}: {disp}")
        buf[off : off + 4] = struct.pack("<i", disp)
        placements.append(
            {
                "offset": off,
                "width": 4,
                "kind": kind,
                "addend": addend,
                "target_va": target_va,
                "source_rule": source_rule,
            }
        )
    return bytes(buf), placements


def run_rust_unit_tests(rustc_cmd: list[str]) -> None:
    with tempfile.TemporaryDirectory() as td:
        bin_out = Path(td) / "bridge_wave1_tests"
        cmd = rustc_cmd + ["--edition=2021", "--test", "-O", "-o", str(bin_out), str(PACKET_DIR / "bridge_wave1.rs")]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        check(proc.returncode == 0, f"rustc --test failed:\n{proc.stderr}")
        run = subprocess.run([str(bin_out)], capture_output=True, text=True)
        check(run.returncode == 0, f"Rust unit tests failed:\n{run.stdout}\n{run.stderr}")


def build_and_verify(write: bool = False, double_build: bool = False, test_rust: bool = False) -> dict:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target node #115 SHA-256 mismatch")

    secs = {s["name"]: s for s in sections(elf)}
    ttext = secs[".text"]
    memcmp_got = resolve_got_symbol(elf, secs, "memcmp")

    registry = byte_progress.load_registry(ROOT)
    windows = registry["windows"]
    by_id = {w["id"]: w for w in windows}
    check(REMOVE_KV_WINDOW_ID in by_id, f"Missing witness {REMOVE_KV_WINDOW_ID} in byte-windows registry")
    remove_kv_va = by_id[REMOVE_KV_WINDOW_ID]["start"]

    # Confirm zero partial overlap with every registered window (exact-span post-promotion safe)
    for wid, _, va, sz in SPECS:
        overlaps = [
            w["id"]
            for w in windows
            if w.get("target") == "node115"
            and (w["start"], w["end"]) != (va, va + sz)
            and not (w["end"] <= va or w["start"] >= va + sz)
        ]
        check(len(overlaps) == 0, f"{wid} overlaps existing byte-windows: {overlaps}")

    rustc_cmd = find_rustc_195()
    extracted = compile_and_extract(rustc_cmd)

    if double_build:
        extracted2 = compile_and_extract(rustc_cmd)
        for wid, _, _, _ in SPECS:
            check(extracted[wid][0] == extracted2[wid][0], f"Double-build non-determinism in {wid}")

    if test_rust:
        run_rust_unit_tests(rustc_cmd)

    unlinked_chunks = []
    placed_chunks = []
    records = []
    total_bytes = 0
    total_relocs = 0
    unlinked_off = 0
    placed_off = 0

    for wid, _, va, sz in SPECS:
        body, rels = extracted[wid]
        check(len(body) == sz, f"Body size mismatch for {wid}: {len(body)} != {sz}")
        toff = ttext["offset"] + (va - ttext["address"])
        tbytes = elf[toff : toff + sz]

        # Check unlinked 0 non-reloc diffs
        masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
        nd_unlinked = sum(1 for i in range(sz) if i not in masked and body[i] != tbytes[i])
        check(nd_unlinked == 0, f"{wid}: expected 0 unlinked non-reloc diffs, got {nd_unlinked}")
        raw_eq_unlinked = sum(1 for a, b in zip(body, tbytes) if a == b)

        # Place relocations purely zero-peeking
        placed, placements = place_relocations(va, body, rels, memcmp_got, remove_kv_va)
        check(placed == tbytes, f"{wid}: placed bytes do not equal target #115 bytes!")

        # Negative control 1: +8 byte shift on every single relocation target must break raw equality
        for p in placements:
            bad = bytearray(placed)
            bad_disp = (p["target_va"] + 8) + p["addend"] - (va + p["offset"])
            bad[p["offset"] : p["offset"] + 4] = struct.pack("<i", bad_disp)
            check(bytes(bad) != tbytes, f"{wid}: +8B shift control at off={p['offset']} was not rejected")

        # Negative control 2: 1-bit flip on first non-reloc byte must break raw equality
        flip = bytearray(placed)
        flip[0] ^= 0x01
        check(bytes(flip) != tbytes, f"{wid}: 1-bit flip control was not rejected")

        # Negative control 3: exact reversal of placed relocations restores unlinked.bin SHA-256
        rev = bytearray(placed)
        for p in placements:
            rev[p["offset"] : p["offset"] + 4] = b"\x00\x00\x00\x00"
        check(sha256_bytes(bytes(rev)) == sha256_bytes(body), f"{wid}: reversal did not match unlinked body")

        unlinked_chunks.append(body)
        placed_chunks.append(placed)
        total_bytes += sz
        total_relocs += len(placements)
        records.append(
            {
                "id": wid,
                "component": "bridge",
                "issue": 3917,
                "start": va,
                "end": va + sz,
                "bytes": sz,
                "unlinked_offset": unlinked_off,
                "placed_offset": placed_off,
                "unlinked_sha256": sha256_bytes(body),
                "placed_sha256": sha256_bytes(placed),
                "target_body_sha256": sha256_bytes(tbytes),
                "unlinked_non_reloc_diffs": nd_unlinked,
                "unlinked_raw_equal_bytes": raw_eq_unlinked,
                "placed_raw_equal_bytes": sz,
                "relocations_placed": len(placements),
                "relocations_remaining": 0,
                "placements": placements,
            }
        )
        unlinked_off += sz
        placed_off += sz

    unlinked_blob = b"".join(unlinked_chunks)
    placed_blob = b"".join(placed_chunks)
    comparison = {
        "schema_version": 1,
        "packet": "RE-011-i3917-bridge-fde-wave1",
        "component": "bridge",
        "issue": 3917,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA,
        "rustc_flags": RUSTC_FLAGS,
        "witnesses": {
            "memcmp_got": memcmp_got,
            "remove_kv_tracking": {"window_id": REMOVE_KV_WINDOW_ID, "va": remove_kv_va},
        },
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "total_raw_equal_bytes": total_bytes,
            "raw_equal_pct": 100.0,
            "relocations_placed": total_relocs,
            "relocations_remaining": 0,
            "non_reloc_diffs": 0,
            "unlinked_bin_sha256": sha256_bytes(unlinked_blob),
            "placed_bin_sha256": sha256_bytes(placed_blob),
        },
        "windows": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if write:
        (PACKET_DIR / "unlinked.bin").write_bytes(unlinked_blob)
        (PACKET_DIR / "placed.bin").write_bytes(placed_blob)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    else:
        check((PACKET_DIR / "unlinked.bin").read_bytes() == unlinked_blob, "unlinked.bin mismatch")
        check((PACKET_DIR / "placed.bin").read_bytes() == placed_blob, "placed.bin mismatch")
        check((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")

    # Verify zero partial overlap against every registered node115 window in the sharded registry (exact-span post-promotion safe)
    for rec in records:
        rs, re_ = rec["start"], rec["end"]
        for w in windows:
            if w.get("target") != "node115" or w["id"].startswith("node115-i3917-bridge-w1-"):
                continue
            ws, we = w["start"], w["end"]
            if (ws, we) == (rs, re_):
                continue
            check(re_ <= ws or rs >= we, f"Wave 1 window {rec['id']} overlaps {w['id']} ({ws:#x}..{we:#x})")

    # Staged byte_progress.load_coverage verification inside ignored work/
    work_dir = ROOT / "work"
    work_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w1-cov-") as td:
        staged = {
            "schema_version": 1,
            "targets": {"node115": registry["targets"]["node115"]},
            "evidence_sha256": {
                f"{PACKET_REL}/placed.bin": sha256_bytes(placed_blob),
                f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
            },
            "windows": [
                {
                    "id": rec["id"],
                    "target": "node115",
                    "component": "bridge",
                    "evidence": f"{PACKET_REL}/comparison.json",
                    "start": rec["start"],
                    "end": rec["end"],
                    "target_body_sha256": rec["target_body_sha256"],
                    "source": {
                        "path": f"{PACKET_REL}/placed.bin",
                        "encoding": "binary",
                        "offset": rec["placed_offset"],
                        "body_sha256": rec["placed_sha256"],
                    },
                }
                for rec in records
            ],
        }
        reg_path = Path(td) / "staged-byte-windows.json"
        reg_path.write_text(json.dumps(staged, sort_keys=True), encoding="utf-8")
        cov = byte_progress.load_coverage(
            ROOT,
            str(reg_path.relative_to(ROOT)),
            json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"],
        )
        bcov = cov["components"]["bridge"]
        check(bcov["windows"] == len(records), f"Expected {len(records)} staged windows, got {bcov['windows']}")
        check(bcov["raw_equal_windows"] == len(records), f"Expected {len(records)} raw-equal windows, got {bcov['raw_equal_windows']}")
        check(bcov["raw_equal_bytes"] == total_bytes, f"Expected {total_bytes} raw-equal B, got {bcov['raw_equal_bytes']}")
        check(bcov["bytes"] == total_bytes, f"Expected {total_bytes} total B, got {bcov['bytes']}")

    return comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--double-build", action="store_true")
    parser.add_argument("--test-rust", action="store_true")
    args = parser.parse_args()
    comp = build_and_verify(write=args.write, double_build=args.double_build, test_rust=args.test_rust)
    s = comp["summary"]
    print(
        f"VERIFIED RE-011-i3917-bridge-fde-wave1: {s['window_count']} FDEs, "
        f"{s['total_raw_equal_bytes']}/{s['total_bytes']} B (100.00% raw-equal), "
        f"{s['relocations_placed']}/{s['relocations_placed']} relocs placed, 0 diffs"
    )


if __name__ == "__main__":
    main()
