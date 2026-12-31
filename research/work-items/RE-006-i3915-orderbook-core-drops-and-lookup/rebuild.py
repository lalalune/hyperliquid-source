#!/usr/bin/env python3
"""Rebuild and verify 64 unmatched first-party node #115 `orderbook` FDEs (7,489 B).

Scope (all strictly disjoint .text FDEs in hl-node #115, 0 non-relocation byte diffs):
  - Books::spot_user_order_ntl (NoopAux 0x556c5e0, LiveAux 0x556c780): 2 x 404 B = 808 B
  - drop_in_place<Slab<BookOrder>> / Vec<SlabEntry<BookOrder>>: 25 x 167 B = 4,175 B
  - drop_in_place<OrderCore> (CGU-A 62 B x 28 + CGU-B 57 B x 1): 29 FDEs = 1,793 B
  - drop_in_place<SlabEntry<BookOrder>> / Option<(BookOrder, bool)>: 4 x 76 B = 304 B
  - drop_in_place<(BookOrder, BookOrder)> (CGU-A 157 B + CGU-B 122 B): 2 FDEs = 279 B
  - drop_in_place<BookOrder>: 2 x 65 B = 130 B
Total: 64 FDEs = 7,489 B.
"""

from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_JSON = REPO_ROOT / "research" / "components.json"

STUBS_RS = PACKET_DIR / "stubs.rs"
SPOT_LOOKUP_RS = PACKET_DIR / "spot_lookup.rs"
JEM_DIR = PACKET_DIR / "jem_drops"
BODIES_BIN = PACKET_DIR / "bodies.bin"
RECORDS_JSON = PACKET_DIR / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300

# 64 strictly disjoint first-party orderbook FDEs (7,489 B):
# (pool_key, label, start_va, size)
TARGETS: list[tuple[str, str, int, int]] = [
    # Pure business logic: Books::spot_user_order_ntl (2 x 404 B = 808 B)
    ("spot_noop", "orderbook Books::spot_user_order_ntl (NoopAux)", 0x556C5E0, 404),
    ("spot_live", "orderbook Books::spot_user_order_ntl (LiveAux)", 0x556C780, 404),
    # drop_in_place<Slab<BookOrder>> / Vec<SlabEntry<BookOrder>> (25 x 167 B = 4,175 B)
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x187BF30, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x18842A0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x1D950C0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x1D9CC30, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x22FB710, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x242AD20, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x242CB90, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x26A8D60, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x26AAF10, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x3003AB0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x300B980, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x38EB630, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x38ECD30, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x38EE8C0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x3D82E40, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x3F1DF70, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x3F26670, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x42313F0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x4850C30, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x4858CA0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x5945F40, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x5948500, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x594A310, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x594A3C0, 167),
    ("drop_slab_a", "orderbook drop_in_place::<Slab<BookOrder>>", 0x5B0B8C0, 167),
    # drop_in_place<(BookOrder, BookOrder)> (157 B + 122 B = 279 B)
    ("drop_pair_a", "orderbook drop_in_place::<(BookOrder, BookOrder)> (CGU-A)", 0x2429F30, 157),
    ("drop_pair_b", "orderbook drop_in_place::<(BookOrder, BookOrder)> (CGU-B)", 0x59474D0, 122),
    # drop_in_place<SlabEntry<BookOrder>> / Option<(BookOrder, bool)> (4 x 76 B = 304 B)
    ("drop_entry_a", "orderbook drop_in_place::<SlabEntry<BookOrder>>", 0x22FC6C0, 76),
    ("drop_entry_a", "orderbook drop_in_place::<SlabEntry<BookOrder>>", 0x3D83940, 76),
    ("drop_entry_a", "orderbook drop_in_place::<SlabEntry<BookOrder>>", 0x4230FF0, 76),
    ("drop_entry_a", "orderbook drop_in_place::<SlabEntry<BookOrder>>", 0x5B0C570, 76),
    # drop_in_place<BookOrder> (2 x 65 B = 130 B)
    ("drop_bo_a", "orderbook drop_in_place::<BookOrder>", 0x2312360, 65),
    ("drop_bo_a", "orderbook drop_in_place::<BookOrder>", 0x4234100, 65),
    # drop_in_place<OrderCore> (CGU-A 28 x 62 B + CGU-B 1 x 57 B = 1,793 B)
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x18A85A0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x1C5FD10, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x1DB5F20, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x23123B0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x243A3B0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x24B6340, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x25FA500, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x26B5B60, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x27838C0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x2CA5EB0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x2E02220, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x3030D60, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x34AEB50, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x36E0C20, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x38FDFC0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x38FE000, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x38FE940, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x38FF620, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x3F437C0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x44E4770, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x487C5B0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x4C35070, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x4DFC9C0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x50F2320, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x51C7AF0, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x5640790, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x57E5190, 62),
    ("drop_core_a", "orderbook drop_in_place::<OrderCore> (CGU-A)", 0x5A57260, 62),
    ("drop_core_b", "orderbook drop_in_place::<OrderCore> (CGU-B)", 0x5957F70, 57),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_target_slice(va: int, size: int) -> bytes:
    off = TEXT_OFF + (va - TEXT_VA)
    with BINARY_PATH.open("rb") as f:
        f.seek(off)
        data = f.read(size)
    if len(data) != size:
        raise RuntimeError(f"Short read at 0x{va:x} ({size} B)")
    return data


def load_fde_map() -> dict[int, int]:
    out: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as f:
        f.readline()
        for line in f:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s, e = int(parts[0], 16), int(parts[1], 16)
                out[s] = e - s
    return out


def parse_obj_funcs(obj_path: Path) -> dict[str, tuple[bytes, list[dict]]]:
    obj = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size, _link, sh_info, _, _ = (
            struct.unpack_from("<IIQQQQIIQQ", obj, off)
        )
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("utf-8", "replace")
        secs.append((i, name, sh_type, sh_offset, sh_size, sh_info))
    relas: dict[int, list[dict]] = {}
    for _, _, st, off, sz, info in secs:
        if st == 4:  # SHT_RELA
            rows = []
            for o in range(off, off + sz, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, o)
                rows.append(
                    {
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_add),
                    }
                )
            relas[info] = sorted(rows, key=lambda r: r["offset"])
    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for idx, name, _, off, sz, _ in secs:
        if name.startswith(".text.") and sz > 0:
            funcs[name] = (
                obj[off : off + sz],
                [r for r in relas.get(idx, []) if 0 <= r["offset"] < sz],
            )
    return funcs


def compile_pools(target_dir: Path) -> tuple[dict[str, tuple[str, bytes, list[dict]]], str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    pools: dict[str, tuple[str, bytes, list[dict]]] = {}

    # 1. Pure-std Books::spot_user_order_ntl (0 external deps)
    with tempfile.TemporaryDirectory(prefix="i3915_b1_spot_") as td:
        tmp = Path(td)
        stubs_rlib = tmp / "libob_i3915_stubs.rlib"
        subprocess.check_call(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name", "ob_i3915_stubs",
                "--crate-type=rlib", "-C", "opt-level=3",
                str(STUBS_RS), "-o", str(stubs_rlib),
            ],
            cwd=tmp,
        )
        subprocess.check_call(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name", "ob_i3915_spot",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                "-C", "save-temps",
                "--extern", f"ob_i3915_stubs={stubs_rlib}", "-L", f"dependency={tmp}",
                str(SPOT_LOOKUP_RS), "-o", str(tmp / "ob_i3915_spot"),
            ],
            cwd=tmp,
        )
        spot_funcs: dict[str, tuple[bytes, list[dict]]] = {}
        for p in sorted(tmp.glob("ob_i3915_spot.*.rcgu.o")):
            spot_funcs.update(parse_obj_funcs(p))
        for pkey, substr in [
            ("spot_noop", "ob_books_spot_user_order_noop"),
            ("spot_live", "ob_books_spot_user_order_live"),
        ]:
            hits = [(k, v) for k, v in spot_funcs.items() if substr in k]
            if len(hits) != 1:
                raise RuntimeError(f"Expected 1 match for {substr}, got {len(hits)}")
            k, (body, rels) = hits[0]
            pools[pkey] = (k, body, rels)

    # 2. Jemalloc-backed orderbook drop_in_place routines (pinned tikv-jemallocator =0.6.0)
    jem_deps = target_dir / "release" / "deps"
    for pat in ("ob_drops_cgua*", "ob_drops_cgub*"):
        for old in jem_deps.glob(pat):
            if old.is_file():
                old.unlink()
        for old in (target_dir / "release").glob(pat):
            if old.is_file():
                old.unlink()
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.check_call(
        [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--bins",
            "--manifest-path", str(JEM_DIR / "Cargo.toml"),
        ],
        cwd=REPO_ROOT,
        env=env,
    )
    jem_a: dict[str, tuple[bytes, list[dict]]] = {}
    for p in sorted(jem_deps.glob("ob_drops_cgua-*.rcgu.o")):
        jem_a.update(parse_obj_funcs(p))
    jem_b: dict[str, tuple[bytes, list[dict]]] = {}
    for p in sorted(jem_deps.glob("ob_drops_cgub-*.rcgu.o")):
        jem_b.update(parse_obj_funcs(p))

    def pick_jem(pool: dict[str, tuple[bytes, list[dict]]], substr: str, expected_sz: int) -> tuple[str, bytes, list[dict]]:
        hits = [
            (k, b, r)
            for k, (b, r) in pool.items()
            if "drop_in_place" in k and substr in k and len(b) == expected_sz
        ]
        if not hits:
            raise RuntimeError(
                f"Expected jem drop for {substr} ({expected_sz} B), got 0: "
                f"{[(k, len(b)) for k, (b, _) in pool.items() if substr in k]}"
            )
        hits.sort(key=lambda x: x[0])
        return hits[0]

    pools["drop_slab_a"] = pick_jem(jem_a, "ob_drops_cgua..Slab$GT$", 167)
    pools["drop_pair_a"] = pick_jem(jem_a, "ob_drops_cgua..BookOrder$C$", 157)
    pools["drop_entry_a"] = pick_jem(jem_a, "ob_drops_cgua..SlabEntry$GT$", 76)
    pools["drop_bo_a"] = pick_jem(jem_a, "ob_drops_cgua..BookOrder$GT$", 65)
    pools["drop_core_a"] = pick_jem(jem_a, "ob_drops_cgua..OrderCore$GT$", 62)
    pools["drop_pair_b"] = pick_jem(jem_b, "ob_drops_cgub..BookOrder$C$", 122)
    pools["drop_core_b"] = pick_jem(jem_b, "ob_drops_cgub..OrderCore$GT$", 57)

    return pools, ver


def run_negative_controls(records: list[dict], bodies: bytes) -> dict[str, int]:
    bit_flips_rejected = 0
    reloc_shifts_rejected = 0
    bad_kind_rejected = 0
    extent_mismatch_rejected = 0

    for rec in records:
        start, end = rec["start"], rec["end"]
        sz = end - start
        src = bodies[rec["source_offset"] : rec["source_offset"] + sz]
        tgt = read_target_slice(start, sz)
        rels = rec["relocations"]

        # 1. Flip a non-relocation byte and verify comparison rejects it
        rel_offsets = set()
        for r in rels:
            rel_offsets.update(range(r["offset"], r["offset"] + r["width"]))
        non_rel = next(i for i in range(sz) if i not in rel_offsets)
        mut = bytearray(src)
        mut[non_rel] ^= 0x01
        res = byte_progress.compare(bytes(mut), tgt, rels)
        if res["relocation_qualified"]:
            raise AssertionError(f"Bit flip control unexpectedly passed at 0x{start:x}+{non_rel}")
        bit_flips_rejected += 1

        # 2. Shift every relocation by +8 (or -8 if near end) and confirm failure
        for idx, r in enumerate(rels):
            shifted = copy.deepcopy(rels)
            new_off = r["offset"] + 8 if r["offset"] + 12 <= sz else r["offset"] - 8
            shifted[idx]["offset"] = new_off
            try:
                res2 = byte_progress.compare(src, tgt, shifted)
                if res2["relocation_qualified"]:
                    raise AssertionError(
                        f"Reloc shift control unexpectedly passed at 0x{start:x} reloc#{idx}"
                    )
            except ValueError:
                pass
            reloc_shifts_rejected += 1

        # 3. Invalid relocation kind rejected
        if rels:
            bad = copy.deepcopy(rels)
            bad[0]["kind"] = 99
            try:
                byte_progress.compare(src, tgt, bad)
                raise AssertionError(f"Bad reloc kind accepted at 0x{start:x}")
            except ValueError:
                bad_kind_rejected += 1

        # 4. Truncated extent rejected
        try:
            byte_progress.compare(src[:-1], tgt, rels)
            raise AssertionError(f"Truncated extent accepted at 0x{start:x}")
        except ValueError:
            extent_mismatch_rejected += 1

    return {
        "bit_flips_rejected": bit_flips_rejected,
        "reloc_shifts_rejected": reloc_shifts_rejected,
        "bad_kind_rejected": bad_kind_rejected,
        "extent_mismatch_rejected": extent_mismatch_rejected,
    }


def check_target_binary() -> None:
    if not BINARY_PATH.is_file():
        raise FileNotFoundError(f"Missing target binary: {BINARY_PATH}")
    if BINARY_PATH.stat().st_size != EXPECTED_BINARY_SIZE:
        raise ValueError("Target binary size mismatch")
    got = sha256_file(BINARY_PATH)
    if got != EXPECTED_BINARY_SHA256:
        raise ValueError(f"Target binary SHA-256 mismatch: {got}")


def build_packet(target_dir: Path, delta_path: Path | None) -> tuple[list[dict], bytes, str]:
    check_target_binary()
    fdes = load_fde_map()
    pools, rustc_ver = compile_pools(target_dir)

    # Sort deterministically by start VA
    ordered = sorted(TARGETS, key=lambda t: t[2])
    bodies_buf = bytearray()
    records: list[dict] = []

    seen_intervals: list[tuple[int, int]] = []
    for pkey, label, start, sz in ordered:
        if fdes.get(start) != sz:
            raise ValueError(
                f"FDE mismatch at 0x{start:x}: expected {sz} B, got {fdes.get(start)}"
            )
        end = start + sz
        for prev_s, prev_e in seen_intervals:
            if not (end <= prev_s or start >= prev_e):
                raise ValueError(f"Internal overlap at 0x{start:x}..0x{end:x}")
        seen_intervals.append((start, end))

        sym, src_body, rels = pools[pkey]
        tgt_body = read_target_slice(start, sz)
        cmp_res = byte_progress.compare(src_body, tgt_body, rels)
        if not cmp_res["relocation_qualified"]:
            raise RuntimeError(
                f"Mismatch at 0x{start:x} ({label}): diffs={cmp_res['non_relocation_difference_offsets']}"
            )
        src_off = len(bodies_buf)
        bodies_buf.extend(src_body)
        records.append(
            {
                "id": f"node115-i3915-ob-b1-{start:x}",
                "label": label,
                "component": "orderbook",
                "pool": pkey,
                "source_symbol": sym,
                "start": start,
                "end": end,
                "start_hex": f"0x{start:x}",
                "end_hex": f"0x{end:x}",
                "size": sz,
                "target_body_sha256": sha256_bytes(tgt_body),
                "source_offset": src_off,
                "source_body_sha256": sha256_bytes(src_body),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "relocation_qualified": cmp_res["relocation_qualified"],
                "relocations": rels,
            }
        )

    bodies = bytes(bodies_buf)
    BODIES_BIN.write_bytes(bodies)
    bodies_sha = sha256_bytes(bodies)

    doc = {
        "schema_version": 1,
        "work_item": "RE-006-i3915-orderbook-core-drops-and-lookup",
        "issue": 3915,
        "component": "orderbook",
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": EXPECTED_BINARY_SHA256,
            "size": EXPECTED_BINARY_SIZE,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "profile": "edition=2021 opt-level=3 overflow-checks=yes lto=thin",
            "allocator": "tikv-jemallocator =0.6.0 (jem_drops); pure std (spot_lookup)",
        },
        "bodies_path": "research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/bodies.bin",
        "bodies_sha256": bodies_sha,
        "summary": {
            "windows": len(records),
            "bytes": sum(r["size"] for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
            "relocation_qualified_windows": sum(1 for r in records if r["relocation_qualified"]),
            "relocation_count": sum(len(r["relocations"]) for r in records),
        },
        "records": records,
    }
    RECORDS_JSON.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    records_sha = sha256_file(RECORDS_JSON)

    if delta_path is not None:
        rel_bodies = "research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/bodies.bin"
        rel_records = "research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/records.json"
        windows = []
        for idx, r in enumerate(records):
            windows.append(
                {
                    "id": r["id"],
                    "label": f"{r['label']} (RE-006-i3915-orderbook-core-drops-and-lookup)",
                    "component": "orderbook",
                    "target": "node115",
                    "start": r["start"],
                    "end": r["end"],
                    "target_body_sha256": r["target_body_sha256"],
                    "source": {
                        "path": rel_bodies,
                        "encoding": "binary",
                        "offset": r["source_offset"],
                        "body_sha256": r["source_body_sha256"],
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": (
                        "Exact node #115 .text FDE rebuilt with rustc +1.95.0 "
                        "(-C opt-level=3 -C overflow-checks=yes -C lto=thin)"
                    ),
                    "evidence": rel_records,
                    "relocations": {
                        "path": rel_records,
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )
        delta_obj = {
            "evidence_sha256": {
                rel_bodies: bodies_sha,
                rel_records: records_sha,
            },
            "windows": windows,
        }
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return records, bodies, rustc_ver


def verify_committed(check_staged_registry: bool = False) -> dict:
    check_target_binary()
    fdes = load_fde_map()
    doc = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
    bodies = BODIES_BIN.read_bytes()
    if sha256_bytes(bodies) != doc["bodies_sha256"]:
        raise ValueError("bodies.bin SHA-256 mismatch against records.json")

    records = doc["records"]
    if len(records) != len(TARGETS):
        raise ValueError(f"Expected {len(TARGETS)} records, got {len(records)}")

    for r in records:
        start, end = r["start"], r["end"]
        sz = end - start
        if fdes.get(start) != sz:
            raise ValueError(f"FDE mismatch at 0x{start:x}")
        src = bodies[r["source_offset"] : r["source_offset"] + sz]
        if sha256_bytes(src) != r["source_body_sha256"]:
            raise ValueError(f"Source digest mismatch at 0x{start:x}")
        tgt = read_target_slice(start, sz)
        if sha256_bytes(tgt) != r["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch at 0x{start:x}")
        cmp_res = byte_progress.compare(src, tgt, r["relocations"])
        if not cmp_res["relocation_qualified"]:
            raise ValueError(f"Non-relocation mismatch at 0x{start:x}")
        for k in (
            "raw_equal_bytes",
            "relocation_bytes",
            "non_relocation_bytes",
            "equal_non_relocation_bytes",
        ):
            if cmp_res[k] != r[k]:
                raise ValueError(f"Metric mismatch {k} at 0x{start:x}")

    if check_staged_registry:
        bw = _load_sharded_registry(REPO_ROOT, BYTE_WINDOWS_JSON)
        comps = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))["components"]
        rel_bodies = "research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/bodies.bin"
        rel_records = "research/work-items/RE-006-i3915-orderbook-core-drops-and-lookup/records.json"
        existing_ids = {w["id"] for w in bw["windows"]}
        new_spans = [(r["start"], r["end"]) for r in records if r["id"] not in existing_ids]
        bw["windows"] = [
            w for w in bw["windows"]
            if not any(w["start"] < ne and ns < w["end"] for ns, ne in new_spans)
        ]
        bw["evidence_sha256"][rel_bodies] = sha256_bytes(bodies)
        bw["evidence_sha256"][rel_records] = sha256_file(RECORDS_JSON)
        for idx, r in enumerate(records):
            if r["id"] in existing_ids:
                continue
            bw["windows"].append(
                {
                    "id": r["id"],
                    "label": f"{r['label']} (RE-006-i3915-orderbook-core-drops-and-lookup)",
                    "component": "orderbook",
                    "target": "node115",
                    "start": r["start"],
                    "end": r["end"],
                    "target_body_sha256": r["target_body_sha256"],
                    "source": {
                        "path": rel_bodies,
                        "encoding": "binary",
                        "offset": r["source_offset"],
                        "body_sha256": r["source_body_sha256"],
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": (
                        "Exact node #115 .text FDE rebuilt with rustc +1.95.0 "
                        "(-C opt-level=3 -C overflow-checks=yes -C lto=thin)"
                    ),
                    "evidence": rel_records,
                    "relocations": {
                        "path": rel_records,
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )
        staged = REPO_ROOT / "work" / "i3915" / "staged-b1-byte-windows.json"
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_text(json.dumps(bw, sort_keys=True), encoding="utf-8")
        try:
            cov = byte_progress.load_coverage(
                REPO_ROOT,
                str(staged.relative_to(REPO_ROOT)),
                comps,
            )
            doc["staged_orderbook_coverage"] = cov["components"]["orderbook"]
        finally:
            staged.unlink(missing_ok=True)

    return doc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="Compile Rust sources and write bodies.bin/records.json")
    ap.add_argument("--verify-only", action="store_true", help="Verify committed bodies.bin and records.json")
    ap.add_argument("--self-test", action="store_true", help="Run negative/corruption controls")
    ap.add_argument("--staged-check", action="store_true", help="Validate staged merge against byte_progress.load_coverage")
    ap.add_argument(
        "--target-dir",
        type=Path,
        default=REPO_ROOT / "work" / "i3915" / "target",
        help="Cargo target directory for offline jem_drops build",
    )
    ap.add_argument(
        "--delta-out",
        type=Path,
        default=REPO_ROOT / "work" / "i3915" / "delta-batch1-orderbook-core-drops-and-lookup.json",
        help="Output path for byte-windows delta JSON (used with --build)",
    )
    args = ap.parse_args()

    if args.build:
        records, bodies, ver = build_packet(args.target_dir, args.delta_out)
        print(
            f"BUILD PASS: {len(records)} FDEs, {len(bodies):,} B, rustc={ver}, "
            f"delta={args.delta_out}"
        )
    doc = verify_committed(check_staged_registry=args.staged_check)
    s = doc["summary"]
    print(
        f"VERIFY PASS: {s['windows']} FDEs ({s['bytes']:,} B, "
        f"{s['raw_equal_bytes']:,} raw-equal B, {s['relocation_count']} relocs / "
        f"{s['relocation_bytes']:,} B, {s['equal_non_relocation_bytes']:,}/{s['non_relocation_bytes']:,} non-reloc equal)"
    )
    if "staged_orderbook_coverage" in doc:
        print(f"STAGED ORDERBOOK COVERAGE: {json.dumps(doc['staged_orderbook_coverage'], sort_keys=True)}")
    if args.self_test:
        bodies = BODIES_BIN.read_bytes()
        ctrl = run_negative_controls(doc["records"], bodies)
        print(f"SELF-TEST PASS: {json.dumps(ctrl, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
