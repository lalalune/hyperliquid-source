#!/usr/bin/env python3
"""Independent zero-peeking relocation placement for 29 node #115 first-party storage windows (6,858 B).

Target: Linux x86-64 artifacts/node/115/hl-node
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Zero native-displacement reading for target prediction:
- 14 Visitor::expecting windows (350 B, 14 PC32): unique singleton .rodata string match
  (excluding ' with ' element-count suffixes).
- 11 archive_fields FieldVisitor windows (6,332 B, 22 PC32): blind .rodata instruction-boundary
  jump-table scan using instruction boundaries disassembled from our own rebuilt source bytes
  + unique 16-byte-aligned .rodata.cst16 (0x44f000 <= va < 0x458000) SIMD chunk matches.
- 4 Debug::fmt windows (DbKind x2, RocksDbShard x2; 176 B, 8 PC32): blind .rodata scan for
  exact u64 variant-length table immediately followed by PC-relative i32 string-pointer table
  resolving to every variant name, ordered monotonically by CGU address.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-009-i3910-storage-relocations-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import capstone
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

VISITOR_SPECS = [
    ("node115-fp-w3-exp-003-enum-evmdbserde-25eb7c0", b"enum EvmDbSerde"),
    ("node115-fp-w3-exp-003-enum-evmdbserde-38db780", b"enum EvmDbSerde"),
    ("node115-fp-w3-exp-003-enum-evmdbserde-50d93e0", b"enum EvmDbSerde"),
    ("node115-fp-w3-exp-040-struct-dbaccountinfo-38dba40", b"struct DbAccountInfo"),
    ("node115-fp-w3-exp-067-struct-indexedartifactserde-1500a40", b"struct IndexedArtifactSerde"),
    ("node115-fp-w3-exp-067-struct-indexedartifactserde-57d19b0", b"struct IndexedArtifactSerde"),
    ("node115-fp-w3-exp-084-struct-nodeartifact-15a0290", b"struct NodeArtifact"),
    ("node115-fp-w3-exp-084-struct-nodeartifact-5616b50", b"struct NodeArtifact"),
    (
        "node115-fp-w3-exp-172-struct-variant-evmdbserde-noevmdb-25eb5b0",
        b"struct variant EvmDbSerde::NoEvmDb",
    ),
    (
        "node115-fp-w3-exp-172-struct-variant-evmdbserde-noevmdb-38dbb60",
        b"struct variant EvmDbSerde::NoEvmDb",
    ),
    (
        "node115-fp-w3-exp-172-struct-variant-evmdbserde-noevmdb-50d95e0",
        b"struct variant EvmDbSerde::NoEvmDb",
    ),
    (
        "node115-fp-w3-exp-173-struct-variant-filesnapshotrequest-l4snapshots-27731f0",
        b"struct variant FileSnapshotRequest::L4Snapshots",
    ),
    ("node115-fp-dbg-w1-storage-2d4a4d0", b"struct EvmArchiveBlock"),
    ("node115-fp-dbg-w1-storage-5b093f0", b"struct EvmArchiveBlock"),
]

ARCHIVE_SPECS = [
    ("node115-fp-storage-archive-fields-1843ad0", 22, []),
    ("node115-fp-storage-archive-fields-1803310", 7, []),
    ("node115-fp-storage-archive-fields-18035b0", 9, []),
    ("node115-fp-storage-archive-fields-22dc460", 7, []),
    ("node115-fp-storage-archive-fields-22dc660", 20, []),
    (
        "node115-fp-storage-archive-fields-22dc980",
        19,
        [
            (179, b"rGas\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            (187, b"maxPriorityFeePe"),
        ],
    ),
    ("node115-fp-storage-archive-fields-22dcd90", 9, []),
    ("node115-fp-storage-archive-fields-22dcec0", 20, []),
    (
        "node115-fp-storage-archive-fields-22dd520",
        19,
        [
            (253, b"maxFeePerBlobGas"),
            (347, b"rGas\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            (355, b"maxPriorityFeePe"),
            (397, b"bVersionedHashes"),
            (405, b"blobVersionedHas"),
        ],
    ),
    ("node115-fp-storage-archive-fields-22dd6f0", 20, []),
    (
        "node115-fp-storage-archive-fields-22ddac0",
        20,
        [
            (261, b"authorizationLis"),
            (269, b"t\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            (363, b"rGas\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            (371, b"maxPriorityFeePe"),
        ],
    ),
]

DBKIND_NAMES = [
    b"Candle",
    b"FundingLedgerUpdates",
    b"NonFundingLedgerUpdates",
    b"BoleInterest",
    b"PortfolioSamples",
    b"UserFills",
    b"AssetTrades",
    b"LegacyRewardHistory",
    b"ExplorerUserTxs",
    b"FundingHistory",
    b"AssetCtxHistory",
    b"OrderHistory",
    b"UserTwapSliceFills",
    b"TwapHistory",
    b"UserPositionSamples",
    b"UserAggregatedFills",
    b"SpotEvents",
    b"GovProposals",
    b"DelegatorEvents",
    b"DelegatorRewardHistory",
    b"ValidatorBucketStats",
    b"EvmTxs",
    b"EvmBlockNumbers",
    b"EvmBlocks",
    b"SettledOutcomes",
    b"SettledQuestions",
    b"EvmStateAccounts",
    b"EvmStateContracts",
    b"EvmStateStorage",
]

SHARD_NAMES = [b"Exchange", b"Rpc", b"EvmState"]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _prior_view(w: dict) -> dict:
    src = w.get("source", {})
    if "prior_candidate" in w and PACKET_REL in str(src.get("path", "")):
        return w["prior_candidate"]
    return w


def load_source(root: Path, w: dict) -> bytes:
    src = _prior_view(w)["source"]
    enc = src.get("encoding", "binary")
    length = w["end"] - w["start"]
    off = src.get("offset", 0)
    if enc == "binary":
        return (root / src["path"]).read_bytes()[off : off + length]
    if "pointer" in src:
        obj = json.loads((root / src["path"]).read_text(encoding="utf-8"))
        for k in src["pointer"]:
            obj = obj[k]
        return bytes.fromhex(obj)[off : off + length]
    if enc == "hex":
        return bytes.fromhex("".join((root / src["path"]).read_text(encoding="utf-8").split()))[off : off + length]
    raise ValueError(f"Unsupported source encoding: {src}")


def load_relocs(root: Path, w: dict) -> list[dict]:
    rel = _prior_view(w)["relocations"]
    obj = json.loads((root / rel["path"]).read_text(encoding="utf-8"))
    for k in rel["pointer"]:
        obj = obj[k]
    return obj


def find_unique_visitor(ro_bytes: bytes, ro_va: int, needle: bytes) -> int:
    hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 6]
        if not after.startswith(b" with "):
            hits.append(ro_va + idx)
        pos = idx + 1
    if len(hits) != 1:
        raise ValueError(f"Expected 1 .rodata hit for {needle!r}, got {len(hits)}: {hits}")
    return hits[0]


def find_unique_cst16(ro_bytes: bytes, ro_va: int, chunk: bytes) -> int:
    if len(chunk) != 16:
        raise ValueError(f"cst16 chunk must be 16 bytes, got {len(chunk)}")
    hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk, pos)
        if idx == -1:
            break
        va = ro_va + idx
        if va % 16 == 0 and 0x44F000 <= va < 0x458000:
            hits.append(va)
        pos = idx + 1
    if len(hits) != 1:
        raise ValueError(f"Expected 1 .rodata.cst16 hit for {chunk!r}, got {len(hits)}: {hits}")
    return hits[0]


def find_unique_jt(ro_bytes: bytes, ro_va: int, start_va: int, valid_offs: set[int], ncells: int) -> int:
    hits = []
    total_bytes = 4 * ncells
    for off in range(0, len(ro_bytes) - total_bytes + 1, 4):
        va = ro_va + off
        ok = True
        for k in range(ncells):
            ck = struct.unpack_from("<i", ro_bytes, off + 4 * k)[0]
            if (va + ck) - start_va not in valid_offs:
                ok = False
                break
        if ok:
            hits.append(va)
    if len(hits) != 1:
        raise ValueError(
            f"Expected 1 jump table for {hex(start_va)} (ncells={ncells}), got {len(hits)}: {[hex(x) for x in hits]}"
        )
    return hits[0]


def find_enum_debug_tables(ro_bytes: bytes, ro_va: int, names: list[bytes]) -> list[tuple[int, int]]:
    n = len(names)
    len_blob = b"".join(struct.pack("<Q", len(x)) for x in names)
    delta = 8 * n
    hits = []
    pos = 0
    while True:
        idx = ro_bytes.find(len_blob, pos)
        if idx == -1:
            break
        len_va = ro_va + idx
        ptr_off = idx + delta
        ptr_va = len_va + delta
        if ptr_off + 4 * n <= len(ro_bytes):
            ok = True
            for i, name in enumerate(names):
                rel = struct.unpack_from("<i", ro_bytes, ptr_off + 4 * i)[0]
                sva = ptr_va + rel
                soff = sva - ro_va
                if not (0 <= soff and soff + len(name) <= len(ro_bytes)) or ro_bytes[soff : soff + len(name)] != name:
                    ok = False
                    break
            if ok:
                hits.append((len_va, ptr_va))
        pos = idx + 1
    return sorted(hits)


def build_all(root: Path):
    target_path = root / TARGET_REL
    elf = target_path.read_bytes()
    actual_sha = sha256_bytes(elf)
    if actual_sha != TARGET_SHA:
        raise RuntimeError(f"Target SHA mismatch: {actual_sha} != {TARGET_SHA}")

    raw_secs = sections(elf)
    secs = {s["name"]: s for s in raw_secs} if isinstance(raw_secs, list) else raw_secs
    ttext = secs[".text"]
    tro = secs[".rodata"]
    ro_bytes = elf[tro["offset"] : tro["offset"] + tro["size"]]
    ro_va = tro["address"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    import byte_progress

    bw = byte_progress.load_registry(root)
    entries = bw["windows"] if isinstance(bw, dict) else bw
    by_id = {w["id"]: w for w in entries}

    dbkind_hits = find_enum_debug_tables(ro_bytes, ro_va, DBKIND_NAMES)
    shard_hits = find_enum_debug_tables(ro_bytes, ro_va, SHARD_NAMES)
    if len(dbkind_hits) != 2 or len(shard_hits) != 2:
        raise RuntimeError(f"Unexpected Debug::fmt table counts: dbkind={dbkind_hits}, shard={shard_hits}")

    plan = []
    for wid, needle in VISITOR_SPECS:
        va = find_unique_visitor(ro_bytes, ro_va, needle)
        plan.append((wid, "visitor_expecting", [(14, va, -4, f"singleton:{needle.decode()}")]))

    for wid, ncells, cst_list in ARCHIVE_SPECS:
        w = by_id[wid]
        s = w["start"]
        src_b = load_source(root, w)
        valid_offs = {ins.address - s for ins in md.disasm(src_b, s)}
        jt_va = find_unique_jt(ro_bytes, ro_va, s, valid_offs, ncells)
        rel_obj = load_relocs(root, w)
        jt_off = rel_obj[0]["offset"]
        placements = [(jt_off, jt_va, -4, f"blind_jt:{ncells}cells")]
        for off, chunk in cst_list:
            va = find_unique_cst16(ro_bytes, ro_va, chunk)
            placements.append((off, va, -4, f"cst16:{chunk.hex()}"))
        plan.append((wid, "archive_field_visitor", placements))

    for wid, cat, (lva, pva) in [
        ("node115-fp-storage-shard-3d5ca00", "enum_debug_fmt", dbkind_hits[0]),
        ("node115-fp-storage-shard-57e9350", "enum_debug_fmt", dbkind_hits[1]),
        ("node115-fp-storage-shard-44e5d80", "enum_debug_fmt", shard_hits[0]),
        ("node115-fp-storage-shard-5aa7780", "enum_debug_fmt", shard_hits[1]),
    ]:
        plan.append((wid, cat, [(6, lva, -4, "len_table"), (17, pva, -4, "rel_ptr_table")]))

    placed_blob = bytearray()
    records = []
    neg_controls = {
        "reloc_shift_plus8_mismatches": 0,
        "reloc_shift_plus8_total": 0,
        "jt_shift_plus4_mismatches": 0,
        "jt_shift_plus4_total": 0,
        "bitflip_mismatches": 0,
        "bitflip_total": 0,
        "reversal_mismatches": 0,
        "reversal_total": 0,
    }

    for wid, category, placements in plan:
        w = by_id[wid]
        s, e = w["start"], w["end"]
        length = e - s
        src_b = load_source(root, w)
        if len(src_b) != length:
            raise RuntimeError(f"Source length mismatch on {wid}: {len(src_b)} != {length}")
        tb = elf[ttext["offset"] + s - ttext["address"] : ttext["offset"] + e - ttext["address"]]
        if sha256_bytes(tb) != w["target_body_sha256"]:
            raise RuntimeError(f"Target window hash mismatch on {wid}")

        prior_raw_eq = sum(1 for a, b in zip(src_b, tb) if a == b)
        buf = bytearray(src_b)
        reloc_rows = []
        for off, target_va, addend, basis in placements:
            disp = target_va + addend - (s + off)
            struct.pack_into("<i", buf, off, disp)
            reloc_rows.append(
                {
                    "offset": off,
                    "kind": "R_X86_64_PC32",
                    "width": 4,
                    "addend": addend,
                    "target_va": hex(target_va),
                    "basis": basis,
                }
            )

        placed = bytes(buf)
        if placed != tb:
            raise RuntimeError(f"Placed bytes did not match target on {wid}")
        if sha256_bytes(placed) != w["target_body_sha256"]:
            raise RuntimeError(f"Placed SHA-256 mismatch on {wid}")

        # Negative controls (all must detect mismatch)
        for off, target_va, addend, basis in placements:
            neg_controls["reloc_shift_plus8_total"] += 1
            pert = bytearray(placed)
            struct.pack_into("<i", pert, off, (target_va + 8) + addend - (s + off))
            if bytes(pert) != tb:
                neg_controls["reloc_shift_plus8_mismatches"] += 1
            if basis.startswith("blind_jt:"):
                neg_controls["jt_shift_plus4_total"] += 1
                pert_jt = bytearray(placed)
                struct.pack_into("<i", pert_jt, off, (target_va + 4) + addend - (s + off))
                if bytes(pert_jt) != tb:
                    neg_controls["jt_shift_plus4_mismatches"] += 1

        neg_controls["bitflip_total"] += 1
        bf = bytearray(placed)
        bf[0] ^= 0x01
        if bytes(bf) != tb and sha256_bytes(bytes(bf)) != w["target_body_sha256"]:
            neg_controls["bitflip_mismatches"] += 1

        neg_controls["reversal_total"] += 1
        if placed[::-1] != tb:
            neg_controls["reversal_mismatches"] += 1

        blob_off = len(placed_blob)
        placed_blob.extend(placed)
        records.append(
            {
                "id": wid,
                "label": w["label"],
                "category": category,
                "start": s,
                "end": e,
                "length": length,
                "placed_offset": blob_off,
                "prior_raw_equal_bytes": prior_raw_eq,
                "placed_raw_equal_bytes": length,
                "gain_bytes": length - prior_raw_eq,
                "target_body_sha256": w["target_body_sha256"],
                "placed_body_sha256": sha256_bytes(placed),
                "raw_equal": True,
                "relocations_placed": reloc_rows,
            }
        )

    summary = {
        "packet": PACKET_REL,
        "component": "storage",
        "issue": 3910,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA,
        "windows_total": len(records),
        "windows_raw_equal": sum(1 for r in records if r["raw_equal"]),
        "bytes_total": sum(r["length"] for r in records),
        "prior_raw_equal_bytes": sum(r["prior_raw_equal_bytes"] for r in records),
        "placed_raw_equal_bytes": sum(r["placed_raw_equal_bytes"] for r in records),
        "raw_equal_gain_bytes": sum(r["gain_bytes"] for r in records),
        "relocations_placed_total": sum(len(r["relocations_placed"]) for r in records),
        "placed_bin_sha256": sha256_bytes(bytes(placed_blob)),
        "negative_controls": neg_controls,
        "records": records,
    }
    return bytes(placed_blob), summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Node #115 storage zero-peeking relocation placer")
    parser.add_argument("--write", action="store_true", help="Write placed.bin, comparison.json, MANIFEST.sha256")
    parser.add_argument("--verify", action="store_true", help="Verify committed placed.bin and comparison.json")
    args = parser.parse_args()

    placed_blob, summary = build_all(ROOT)
    nc = summary["negative_controls"]
    if nc["reloc_shift_plus8_mismatches"] != nc["reloc_shift_plus8_total"]:
        raise SystemExit("Negative control failed: reloc_shift_plus8")
    if nc["jt_shift_plus4_mismatches"] != nc["jt_shift_plus4_total"]:
        raise SystemExit("Negative control failed: jt_shift_plus4")
    if nc["bitflip_mismatches"] != nc["bitflip_total"]:
        raise SystemExit("Negative control failed: bitflip")
    if nc["reversal_mismatches"] != nc["reversal_total"]:
        raise SystemExit("Negative control failed: reversal")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_blob)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.verify:
        committed_bin = (PACKET_DIR / "placed.bin").read_bytes()
        if committed_bin != placed_blob:
            raise SystemExit("placed.bin does not match rebuilt zero-peeking placements")
        committed_json = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        if committed_json != summary:
            raise SystemExit("comparison.json does not match rebuilt summary")

    print(
        f"OK: {summary['windows_raw_equal']}/{summary['windows_total']} storage windows "
        f"({summary['bytes_total']} B, +{summary['raw_equal_gain_bytes']} raw-equal B, "
        f"{summary['relocations_placed_total']} PC32 relocs) 100.00% raw-equal; "
        f"negative controls {nc['reloc_shift_plus8_mismatches']}/{nc['reloc_shift_plus8_total']} (+8B), "
        f"{nc['jt_shift_plus4_mismatches']}/{nc['jt_shift_plus4_total']} (+4B JT), "
        f"{nc['bitflip_mismatches']}/{nc['bitflip_total']} (bitflip), "
        f"{nc['reversal_mismatches']}/{nc['reversal_total']} (reversal)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
