#!/usr/bin/env python3
"""Deterministic clean-room rustc +1.95.0 builder & verifier for #115 WireSignature encoders.

Reconstructs two genuinely uncompared Node #115 FDEs (`+621 B`, zero registry overlap):
1. `0x2cd80f0..0x2cd8262` (370 B): `<(U256, U256, &u8) as Encode>::encode`
2. `0x232d9e0..0x232dadb` (251 B): `<Vec<WireSignature> as Encode>::encode` (disjoint transport FDE)

Zero target `.text` peeking during relocation placement:
- `varint_encode_u64` VA (`0x2935e30`) comes strictly from held-out `foundation`
  registry entry `node115-w2-thinlto-2935e30`.
- `RawVecInner::do_reserve_and_handle` VA (`0x231e050`) comes strictly from
  held-out `foundation` registry entry `node115-coll-w12-231e050`.
- `<(U256, U256, &u8) as Encode>::encode` VA (`0x2cd80f0`) is the internal
  sibling matched in this same packet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_ID = "RE-012-i3911-wire-signature-bincode-encoders"
PACKET_REL = f"research/work-items/{PACKET_ID}"
PACKET_DIR = REPO_ROOT / PACKET_REL

TARGETS = (
    {
        "id": "node115-fp-i3911-wire-sig-tuple-encode-2cd80f0",
        "label": "<(U256, U256, &u8) as bincode::Encode>::encode",
        "symbol_match": "$LP$A$C$B$C$C$RP$",
        "start": 0x2CD80F0,
        "end": 0x2CD8262,
        "expected_relocs": 9,
    },
    {
        "id": "node115-fp-i3911-wire-sig-vec-encode-232d9e0",
        "label": "<Vec<WireSignature> as bincode::Encode>::encode",
        "symbol_match": "vec..Vec",
        "start": 0x232D9E0,
        "end": 0x232DADB,
        "expected_relocs": 2,
    },
)

HELDOUT_VARINT_ID = "node115-w2-thinlto-2935e30"
HELDOUT_RESERVE_ID = "node115-coll-w12-231e050"


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise RuntimeError(msg)


def _parse_obj_funcs(data: bytes) -> list[tuple[str, bytes, list[dict]]]:
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]

    sym_names: dict[int, str] = {}
    syms_by_sec: dict[int, list[tuple[str, int, int]]] = {}
    for s in secs:
        if s[1] == 2:  # SHT_SYMTAB
            str_off = secs[s[6]][4]
            idx = 0
            for pos in range(s[4], s[4] + s[5], s[9]):
                st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from(
                    "<IBBHQQ", data, pos
                )
                p = str_off + st_name
                name = data[p : data.index(b"\x00", p)].decode("utf-8", "replace")
                sym_names[idx] = name
                if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < e_shnum:
                    syms_by_sec.setdefault(st_shndx, []).append((name, st_val, st_size))
                idx += 1

    rels_by_sec: dict[int, list[dict]] = {}
    for s in secs:
        if s[1] == 4:  # SHT_RELA
            rels: list[dict] = []
            for pos in range(s[4], s[4] + s[5], s[9]):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                rels.append(
                    {
                        "offset": r_off,
                        "kind": r_type,
                        "addend": r_addend,
                        "symbol": sym_names.get(r_sym, ""),
                    }
                )
            rels_by_sec[s[7]] = rels

    out: list[tuple[str, bytes, list[dict]]] = []
    for shndx, sym_list in syms_by_sec.items():
        s = secs[shndx]
        sec_bytes = data[s[4] : s[4] + s[5]]
        rels = rels_by_sec.get(shndx, [])
        for name, val, size in sym_list:
            body = sec_bytes[val : val + size]
            frels = [
                {
                    "offset": r["offset"] - val,
                    "kind": r["kind"],
                    "addend": r["addend"],
                    "symbol": r["symbol"],
                }
                for r in rels
                if val <= r["offset"] < val + size
            ]
            frels.sort(key=lambda r: r["offset"])
            out.append((name, body, frels))
    return out


def _compile_once(packet_dir: Path, out_dir: Path) -> dict[str, tuple[str, bytes, list[dict]]]:
    common = [
        "--edition=2021",
        "-C",
        "overflow-checks=yes",
        "-C",
        "opt-level=3",
        "-C",
        "embed-bitcode=yes",
        "-A",
        "dead_code",
    ]
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            *common,
            "-C",
            "relocation-model=pie",
            "-C",
            "codegen-units=1",
            "--crate-type=rlib",
            "--crate-name=wire_sig_lib",
            str(packet_dir / "wire_sig_lib.rs"),
            "--out-dir",
            str(out_dir),
        ],
        check=True,
    )
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            *common,
            "--crate-type=bin",
            "--crate-name=link",
            "--extern",
            f"wire_sig_lib={out_dir / 'libwire_sig_lib.rlib'}",
            "-L",
            f"dependency={out_dir}",
            "-C",
            "lto=thin",
            "-C",
            "save-temps",
            "--emit=obj,link",
            str(packet_dir / "link.rs"),
            "--out-dir",
            str(out_dir),
        ],
        check=True,
    )
    # Execute compiled binary to verify runtime encoding contract tests pass.
    subprocess.run([str(out_dir / "link")], check=True)

    found: dict[str, tuple[str, bytes, list[dict]]] = {}
    for obj in sorted(out_dir.glob("*.rcgu.o")):
        for sym, body, rels in _parse_obj_funcs(obj.read_bytes()):
            if "Encode$GT$6encode" not in sym:
                continue
            for spec in TARGETS:
                if spec["symbol_match"] in sym:
                    _require(spec["id"] not in found, f"duplicate symbol match for {spec['id']}")
                    found[spec["id"]] = (sym, body, rels)
    _require(len(found) == len(TARGETS), f"expected {len(TARGETS)} symbols, found {list(found)}")
    return found


def build_and_verify(
    repo_root: Path, double_build: bool = False
) -> tuple[bytes, bytes, dict, bytes, dict]:
    target_path = repo_root / TARGET_REL
    blob = target_path.read_bytes()
    _require(len(blob) == TARGET_SIZE, f"unexpected target size: {len(blob)}")
    _require(hashlib.sha256(blob).hexdigest() == TARGET_SHA256, "target SHA-256 mismatch")
    text_sec = next(s for s in sections(blob) if s["name"] == ".text")

    reg = bp.load_registry(repo_root, "research/byte-windows.json")
    by_id = {w["id"]: w for w in reg["windows"] if w.get("target") == "node115"}
    _require(HELDOUT_VARINT_ID in by_id, f"missing heldout varint window {HELDOUT_VARINT_ID}")
    _require(HELDOUT_RESERVE_ID in by_id, f"missing heldout reserve window {HELDOUT_RESERVE_ID}")
    _require(by_id[HELDOUT_VARINT_ID]["component"] != "transport", "varint witness must be held-out")
    _require(by_id[HELDOUT_RESERVE_ID]["component"] != "transport", "reserve witness must be held-out")

    va_varint = int(by_id[HELDOUT_VARINT_ID]["start"])
    va_reserve = int(by_id[HELDOUT_RESERVE_ID]["start"])
    va_tuple = TARGETS[0]["start"]

    with tempfile.TemporaryDirectory(prefix="wire-sig-b1-") as d1:
        built1 = _compile_once(PACKET_DIR, Path(d1))
    if double_build:
        with tempfile.TemporaryDirectory(prefix="wire-sig-b2-") as d2:
            built2 = _compile_once(PACKET_DIR, Path(d2))
        for spec in TARGETS:
            wid = spec["id"]
            _require(built1[wid][1] == built2[wid][1], f"non-deterministic body for {wid}")
            _require(built1[wid][2] == built2[wid][2], f"non-deterministic relocs for {wid}")

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    total_bytes = 0
    total_relocs = 0

    for spec in TARGETS:
        wid = spec["id"]
        s, e = spec["start"], spec["end"]
        n = e - s
        sym, unlinked, rels = built1[wid]
        _require(len(unlinked) == n, f"length mismatch for {wid}: {len(unlinked)} != {n}")
        _require(len(rels) == spec["expected_relocs"], f"reloc count mismatch for {wid}: {len(rels)}")

        # Phase 1: Zero-peeking relocation placement from held-out foundation VAs + sibling VA.
        buf = bytearray(unlinked)
        placed_slots: list[dict] = []
        for r in rels:
            rsym = r["symbol"]
            off = r["offset"]
            addend = r["addend"]
            if "varint_encode_u64" in rsym:
                dst_va = va_varint
                oracle = f"heldout:{HELDOUT_VARINT_ID}"
            elif "do_reserve_and_handle" in rsym:
                dst_va = va_reserve
                oracle = f"heldout:{HELDOUT_RESERVE_ID}"
            elif "$LP$A$C$B$C$C$RP$" in rsym:
                dst_va = va_tuple
                oracle = f"sibling:{TARGETS[0]['id']}"
            else:
                raise RuntimeError(f"unexpected relocation symbol in {wid}: {rsym}")
            disp = dst_va + addend - (s + off)
            enc = struct.pack("<i", disp)
            prior_field_hex = unlinked[off : off + 4].hex()
            buf[off : off + 4] = enc
            placed_slots.append(
                {
                    "offset": off,
                    "kind": r["kind"],
                    "addend": addend,
                    "symbol": rsym,
                    "oracle": oracle,
                    "destination_va": dst_va,
                    "destination_hex": hex(dst_va),
                    "encoded_hex": enc.hex(),
                    "prior_field_hex": prior_field_hex,
                }
            )

        # Phase 2: Post-placement verification against Node #115 .text.
        t_off = text_sec["offset"] + (s - text_sec["address"])
        tbytes = blob[t_off : t_off + n]
        placed_slice = bytes(buf)

        unlinked_cmp = bp.compare(
            unlinked,
            tbytes,
            [{"offset": r["offset"], "kind": r["kind"], "addend": r["addend"]} for r in rels],
        )
        _require(
            unlinked_cmp["relocation_qualified"]
            and len(unlinked_cmp["non_relocation_difference_offsets"]) == 0,
            f"unlinked non-reloc diff for {wid}: {unlinked_cmp['non_relocation_difference_offsets']}",
        )
        placed_cmp = bp.compare(placed_slice, tbytes, [])
        _require(placed_slice == tbytes and placed_cmp["raw_equal"], f"placed raw mismatch for {wid}")

        u_off = len(unlinked_buf)
        unlinked_buf.extend(unlinked)
        p_off = len(placed_buf)
        placed_buf.extend(placed_slice)

        total_bytes += n
        total_relocs += len(placed_slots)

        records.append(
            {
                "id": wid,
                "label": spec["label"],
                "symbol": sym,
                "start": s,
                "end": e,
                "start_hex": hex(s),
                "end_hex": hex(e),
                "bytes": n,
                "unlinked_offset": u_off,
                "unlinked_body_sha256": bp.digest(unlinked),
                "source_offset": p_off,
                "source_body_sha256": bp.digest(placed_slice),
                "target_body_sha256": bp.digest(tbytes),
                "relocations": None,
                "placed_relocations": placed_slots,
                "unlinked_non_relocation_bytes": unlinked_cmp["non_relocation_bytes"],
                "unlinked_equal_non_relocation_bytes": unlinked_cmp["equal_non_relocation_bytes"],
                "raw_equal_bytes": placed_cmp["raw_equal_bytes"],
                "raw_equal": True,
                "relocation_qualified": True,
            }
        )

        delta_windows.append(
            {
                "id": wid,
                "component": "transport",
                "target": "node115",
                "start": s,
                "end": e,
                "target_body_sha256": bp.digest(tbytes),
                "label": spec["label"],
                "evidence": f"{PACKET_REL}/comparison.json",
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": p_off,
                    "body_sha256": bp.digest(placed_slice),
                },
                "relocations": None,
            }
        )

    unlinked_bytes = bytes(unlinked_buf)
    placed_bytes = bytes(placed_buf)
    comparison = {
        "schema_version": 1,
        "work_item": PACKET_ID,
        "issue": 3911,
        "component": "transport",
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc +1.95.0 (zero external dependencies, #![forbid(unsafe_code)])",
        "summary": {
            "matched_windows": len(records),
            "matched_bytes": total_bytes,
            "full_raw_equal_windows": len(records),
            "full_raw_equal_bytes": total_bytes,
            "placed_relocations": total_relocs,
            "surviving_relocations": 0,
            "non_relocation_diffs": 0,
            "unlinked_bin_sha256": bp.digest(unlinked_bytes),
            "placed_bin_sha256": bp.digest(placed_bytes),
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=False) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": bp.digest(comp_bytes),
            f"{PACKET_REL}/placed.bin": bp.digest(placed_bytes),
        },
        "windows": delta_windows,
    }
    return unlinked_bytes, placed_bytes, comparison, comp_bytes, delta


def stage_check(repo_root: Path, delta: dict) -> dict:
    comps = json.loads((repo_root / "research/components.json").read_text(encoding="utf-8"))[
        "components"
    ]
    reg = bp.load_registry(repo_root, "research/byte-windows.json")
    existing = [w for w in reg["windows"] if w.get("target") == "node115"]
    already = {w["id"] for w in existing}

    to_add: list[dict] = []
    for nw in delta["windows"]:
        if nw["id"] in already:
            continue
        for ew in existing:
            if not (ew["end"] <= nw["start"] or ew["start"] >= nw["end"]):
                raise RuntimeError(
                    f"overlap between {nw['id']} ({hex(nw['start'])}..{hex(nw['end'])}) "
                    f"and existing {ew['id']} ({hex(ew['start'])}..{hex(ew['end'])})"
                )
        to_add.append(nw)

    mini = {
        "schema_version": reg["schema_version"],
        "targets": reg["targets"],
        "evidence_sha256": dict(delta["evidence_sha256"]),
        "windows": delta["windows"],
    }
    stage_dir = repo_root / "work/i3911"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
    ) as tf:
        json.dump(mini, tf)
        tf.flush()
        cov = bp.load_coverage(repo_root, str(Path(tf.name).relative_to(repo_root)), comps)

    tr = cov["components"]["transport"]
    return {
        "net_new_windows_vs_registry": len(to_add),
        "staged_transport_raw_equal_windows": tr["raw_equal_windows"],
        "staged_transport_raw_equal_bytes": tr["raw_equal_bytes"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write unlinked.bin, placed.bin, comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify rebuilt outputs match committed files")
    ap.add_argument("--double-build", action="store_true", help="Build twice independently and verify bit-exact determinism")
    ap.add_argument("--stage-check", action="store_true", help="Verify zero overlap and staged byte_progress.load_coverage")
    args = ap.parse_args()

    _require(shutil.which("rustc") is not None, "rustc is required to run verify.py")
    unlinked, placed, comp, comp_bytes, delta = build_and_verify(
        REPO_ROOT, double_build=args.double_build
    )
    if args.write:
        (PACKET_DIR / "unlinked.bin").write_bytes(unlinked)
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    if args.check:
        _require((PACKET_DIR / "unlinked.bin").read_bytes() == unlinked, "unlinked.bin mismatch")
        _require((PACKET_DIR / "placed.bin").read_bytes() == placed, "placed.bin mismatch")
        _require((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")
    if args.stage_check:
        print(json.dumps(stage_check(REPO_ROOT, delta), indent=2))
    print(json.dumps(comp["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
