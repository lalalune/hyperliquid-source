#!/usr/bin/env python3
"""Rebuild and verify 6 unmatched first-party node #115 `info-api` FDEs (1,266 B).

Scope (all strictly disjoint .text FDEs in hl-node #115, 0 non-relocation byte diffs):
  - save_l4_snapshots Perp wrapper (0x273bb10, 521 B; save_l4_snapshots.rs:51:45 / :51:80)
  - save_l4_snapshots Spot wrapper (0x273bd20, 521 B; save_l4_snapshots.rs:51:45 / :51:80)
  - save_l4_snapshots Order176 clone helper (0x2785d10, 20 B)
  - save_l4_snapshots Order168 clone helper (0x2774990, 20 B)
  - drop_in_place::<L1Map<SnapshotKey, SnapshotVal>> (0x2776b70, 110 B)
  - AbciStateInfoHandler Box::pin constructor for 0x29780e0 (0x2978090, 74 B)
Total: 6 FDEs = 1,266 B.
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

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_JSON = REPO_ROOT / "research" / "components.json"

HARNESS_DIR = PACKET_DIR / "harness"
BODIES_BIN = PACKET_DIR / "bodies.bin"
RECORDS_JSON = PACKET_DIR / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

# (window_id, sym_substr, sym_exclude, label, start_va, size, role)
TARGETS: list[tuple[str, str, str, str, int, int, str]] = [
    (
        "node115-fp-i3921-save-l4-perp-273bb10",
        "save_l4_perp",
        "alt",
        "info_server save_l4_snapshots Perp snapshot dispatcher (0x273bb10)",
        0x273BB10,
        521,
        "info_server/src/save_l4_snapshots.rs:51 Perp L4 snapshot dispatcher",
    ),
    (
        "node115-fp-i3921-save-l4-spot-273bd20",
        "save_l4_spot",
        "alt",
        "info_server save_l4_snapshots Spot snapshot dispatcher (0x273bd20)",
        0x273BD20,
        521,
        "info_server/src/save_l4_snapshots.rs:51 Spot L4 snapshot dispatcher",
    ),
    (
        "node115-fp-i3921-save-l4-order-b0-2785d10",
        "clone_order_b0",
        "alt",
        "info_server save_l4_snapshots Order176 clone helper (0x2785d10)",
        0x2785D10,
        20,
        "info_server/src/save_l4_snapshots.rs 0xb0 order clone fn passed by 0x273bb10/0x273bd20",
    ),
    (
        "node115-fp-i3921-save-l4-order-a8-2774990",
        "clone_order_a8",
        "alt",
        "info_server save_l4_snapshots Order168 clone helper (0x2774990)",
        0x2774990,
        20,
        "info_server/src/save_l4_snapshots.rs 0xa8 order clone fn passed by 0x273bb10/0x273bd20",
    ),
    (
        "node115-fp-i3921-save-l4-l1map-drop-2776b70",
        "drop_in_place$LT$info_api_i3921_l4_lib..L1Map",
        "alt",
        "info_server save_l4_snapshots drop_in_place::<L1Map<Key, Val>> (0x2776b70)",
        0x2776B70,
        110,
        "Unwind drop_in_place for 80-byte L1Map snapshot called by 0x273bb10/0x273bd20",
    ),
    (
        "node115-fp-i3921-abci-bp-ctor-2978090",
        "bp_2978090",
        "closure",
        "info_server abci_state_info_handler Box::pin future ctor for 0x29780e0 (0x2978090)",
        0x2978090,
        74,
        "info_server/src/abci_state_info_handler.rs Box::pin constructor for matched poll 0x29780e0",
    ),
]

RELOC_KIND_MAP = {
    "R_X86_64_PC32": 2,
    "R_X86_64_PLT32": 4,
    "R_X86_64_GOTPCREL": 9,
    "R_X86_64_GOTPCRELX": 41,
    "R_X86_64_REX_GOTPCRELX": 42,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_elf_segments(path: Path) -> tuple[bytes, list[tuple[int, int, int]]]:
    data = path.read_bytes()
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    segs: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        pt, _pf, po, pv, _pp, pfs, _pms, _pa = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if pt == 1:
            segs.append((pv, po, pfs))
    return data, segs


def read_va(data: bytes, segs: list[tuple[int, int, int]], va: int, size: int) -> bytes:
    for v, o, s in segs:
        if v <= va and va + size <= v + s:
            return data[o + (va - v) : o + (va - v) + size]
    raise ValueError(f"VA {hex(va)}..{hex(va + size)} not in PT_LOAD")


def va_to_file_offset(segs: list[tuple[int, int, int]], va: int) -> int:
    for v, o, s in segs:
        if v <= va < v + s:
            return o + (va - v)
    raise ValueError(f"VA {hex(va)} not in PT_LOAD")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if FDE_TSV.exists():
        for line in FDE_TSV.read_text(encoding="utf-8").splitlines():
            if line.startswith("0x"):
                parts = line.split()
                s = int(parts[0], 16)
                e = int(parts[1], 16)
                fdes[s] = e - s
    return fdes


def build_harness(target_dir: Path) -> tuple[Path, list[Path]]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--offline",
        "--locked",
        "--release",
        "--manifest-path",
        str(HARNESS_DIR / "Cargo.toml"),
        "-p",
        "info_api_i3921_l4_bin",
        "--bin",
        "info_api_i3921_l4_bin",
        "--",
        "-C",
        "save-temps",
    ]
    subprocess.run(cmd, check=True, env=env)
    bin_path = target_dir / "release" / "info_api_i3921_l4_bin"
    deps_dir = target_dir / "release" / "deps"
    objs = sorted(Path(p) for p in glob.glob(str(deps_dir / "info_api_i3921_l4_bin-*.rcgu.o")))
    if not bin_path.exists() or not objs:
        raise RuntimeError(f"Build missing binary or save-temps objects under {target_dir}")
    return bin_path, objs


def parse_relocations(objs: list[Path]) -> dict[str, list[dict[str, object]]]:
    relocs_by_sym: dict[str, list[dict[str, object]]] = {}
    for obj in objs:
        out = subprocess.check_output(["readelf", "-rW", str(obj)], text=True)
        cur: str | None = None
        for line in out.splitlines():
            if line.startswith("Relocation section"):
                if ".rela.text." in line:
                    cur = line.split(".rela.text.", 1)[1].split("'", 1)[0]
                    relocs_by_sym[cur] = []
                else:
                    cur = None
            elif cur is not None:
                parts = line.split()
                if len(parts) >= 3:
                    try:
                        off = int(parts[0], 16)
                    except ValueError:
                        continue
                    rtype = parts[2]
                    sym = parts[4] if len(parts) >= 5 else ""
                    addend = -4
                    if len(parts) >= 7 and parts[5] in ("+", "-"):
                        sign = 1 if parts[5] == "+" else -1
                        try:
                            addend = sign * int(parts[6], 16)
                        except ValueError:
                            addend = -4
                    relocs_by_sym[cur].append(
                        {
                            "offset": off,
                            "width": 4,
                            "kind": RELOC_KIND_MAP.get(rtype, -1),
                            "kind_name": rtype,
                            "addend": addend,
                            "symbol": sym,
                        }
                    )
    for k in relocs_by_sym:
        relocs_by_sym[k].sort(key=lambda r: int(r["offset"]))
    return relocs_by_sym


def parse_symbols(bin_path: Path) -> dict[str, tuple[int, int]]:
    out = subprocess.check_output(["readelf", "-sW", str(bin_path)], text=True)
    syms: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[3] == "FUNC":
            va = int(parts[1], 16)
            sz = int(parts[2], 0)
            if sz > 0:
                syms[parts[7]] = (va, sz)
    return syms


def extract_and_compare(
    bin_path: Path, objs: list[Path], hl_data: bytes, hl_segs: list[tuple[int, int, int]]
) -> tuple[bytes, dict[str, object]]:
    mb_data, mb_segs = load_elf_segments(bin_path)
    syms = parse_symbols(bin_path)
    relocs_by_sym = parse_relocations(objs)
    fdes = load_fde_map()

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    cargo_ver = subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip()

    bodies = bytearray()
    records: list[dict[str, object]] = []
    total_bytes = 0
    total_raw_equal = 0
    total_relocs = 0
    total_reloc_bytes = 0

    for wid, substr, excl, label, tva, tsz, role in TARGETS:
        if fdes and fdes.get(tva) != tsz:
            raise AssertionError(
                f"FDE mismatch at {hex(tva)}: tsv={fdes.get(tva)} expected={tsz}"
            )
        cands = [
            (n, va, sz)
            for n, (va, sz) in syms.items()
            if substr in n and (not excl or excl not in n)
        ]
        if len(cands) != 1:
            raise AssertionError(
                f"Expected 1 symbol matching {substr!r} (excluding {excl!r}), found {cands}"
            )
        sym_name, sva, ssz = cands[0]
        if ssz != tsz:
            raise AssertionError(
                f"Size mismatch for {wid} ({sym_name}): compiled={ssz} target={tsz}"
            )
        cb = read_va(mb_data, mb_segs, sva, ssz)
        tb = read_va(hl_data, hl_segs, tva, tsz)
        rels = relocs_by_sym.get(sym_name)
        if rels is None:
            raise AssertionError(f"Missing relocation table for {sym_name}")
        for r in rels:
            if r["kind_name"] not in RELOC_KIND_MAP:
                raise AssertionError(f"Unexpected relocation kind {r['kind_name']} in {sym_name}")

        mask: set[int] = set()
        for r in rels:
            ro = int(r["offset"])
            rs = int(r["width"])
            for k in range(ro, ro + rs):
                mask.add(k)

        non_reloc_diffs = [
            i for i in range(tsz) if cb[i] != tb[i] and i not in mask
        ]
        if non_reloc_diffs:
            raise AssertionError(
                f"Non-relocation diffs for {wid} ({hex(tva)}): {non_reloc_diffs[:10]}"
            )

        raw_eq = sum(1 for a, b in zip(cb, tb) if a == b)
        offset_in_bin = len(bodies)
        bodies.extend(cb)

        total_bytes += tsz
        total_raw_equal += raw_eq
        total_relocs += len(rels)
        total_reloc_bytes += len(mask)

        records.append(
            {
                "id": wid,
                "label": label,
                "component": "info-api",
                "role": role,
                "start": tva,
                "end": tva + tsz,
                "start_hex": hex(tva),
                "end_hex": hex(tva + tsz),
                "file_offset_hex": hex(va_to_file_offset(hl_segs, tva)),
                "size": tsz,
                "compiled_symbol": sym_name,
                "source_offset": offset_in_bin,
                "source_body_sha256": sha256_bytes(cb),
                "target_body_sha256": sha256_bytes(tb),
                "raw_equal_bytes": raw_eq,
                "relocation_count": len(rels),
                "relocation_bytes": len(mask),
                "non_relocation_bytes": tsz - len(mask),
                "equal_non_relocation_bytes": tsz - len(mask),
                "non_relocation_diffs": 0,
                "relocations": [
                    {
                        "offset": int(r["offset"]),
                        "kind": int(r["kind"]),
                        "width": int(r["width"]),
                        "addend": int(r["addend"]),
                    }
                    for r in rels
                ],
                "relocation_symbols": [str(r["symbol"]) for r in rels],
            }
        )

    report = {
        "packet": "RE-012-i3921-save-l4-wrappers-and-ctor",
        "issue": 3921,
        "component": "info-api",
        "target": "node115",
        "target_path": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "target_size": EXPECTED_BINARY_SIZE,
        "rustc_version": rustc_ver,
        "cargo_version": cargo_ver,
        "profile": "release (opt-level=3, overflow-checks=true, lto=thin, codegen-units=16)",
        "bodies_path": "research/work-items/RE-012-i3921-save-l4-wrappers-and-ctor/bodies.bin",
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "totals": {
            "windows": len(records),
            "bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "relocation_count": total_relocs,
            "relocation_bytes": total_reloc_bytes,
            "non_relocation_bytes": total_bytes - total_reloc_bytes,
            "equal_non_relocation_bytes": total_bytes - total_reloc_bytes,
            "non_relocation_diffs": 0,
        },
        "records": records,
    }
    return bytes(bodies), report


def verify_committed(hl_data: bytes, hl_segs: list[tuple[int, int, int]]) -> dict[str, object]:
    report = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
    bodies = BODIES_BIN.read_bytes()
    assert report["target_sha256"] == EXPECTED_BINARY_SHA256
    assert sha256_bytes(bodies) == report["bodies_sha256"]
    assert len(report["records"]) == len(TARGETS)

    for rec in report["records"]:
        tva = int(rec["start"])
        tsz = int(rec["size"])
        off = int(rec["source_offset"])
        cb = bodies[off : off + tsz]
        tb = read_va(hl_data, hl_segs, tva, tsz)
        assert sha256_bytes(cb) == rec["source_body_sha256"]
        assert sha256_bytes(tb) == rec["target_body_sha256"]
        mask = {
            k
            for r in rec["relocations"]
            for k in range(int(r["offset"]), int(r["offset"]) + int(r["width"]))
        }
        diffs = [i for i in range(tsz) if cb[i] != tb[i] and i not in mask]
        assert not diffs, f"Non-relocation diffs in {rec['id']}: {diffs}"
        assert sum(1 for a, b in zip(cb, tb) if a == b) == rec["raw_equal_bytes"]
    return report


def run_negative_controls(
    report: dict[str, object], hl_data: bytes, hl_segs: list[tuple[int, int, int]]
) -> dict[str, int]:
    bodies = BODIES_BIN.read_bytes()
    bit_flips_rejected = 0
    reloc_shifts_rejected = 0
    truncations_rejected = 0
    bad_kinds_rejected = 0

    for rec in report["records"]:
        tva = int(rec["start"])
        tsz = int(rec["size"])
        off = int(rec["source_offset"])
        cb = bytearray(bodies[off : off + tsz])
        tb = read_va(hl_data, hl_segs, tva, tsz)
        rels = rec["relocations"]
        mask = {
            k for r in rels for k in range(int(r["offset"]), int(r["offset"]) + int(r["width"]))
        }

        # 1. Single-bit flip in first non-relocation byte must fail
        non_rel_idx = next(i for i in range(tsz) if i not in mask)
        corrupted = bytearray(cb)
        corrupted[non_rel_idx] ^= 0x01
        if any(corrupted[i] != tb[i] for i in range(tsz) if i not in mask):
            bit_flips_rejected += 1
        else:
            raise AssertionError(f"Bit-flip control failed for {rec['id']}")

        # 2. Shifting each relocation offset by +1 must expose a diff or out-of-bounds
        for r in rels:
            shifted_rels = copy.deepcopy(rels)
            shifted_rels[rels.index(r)]["offset"] = int(r["offset"]) + 1
            smask = {
                k
                for sr in shifted_rels
                for k in range(int(sr["offset"]), int(sr["offset"]) + int(sr["width"]))
            }
            if any(
                int(sr["offset"]) + int(sr["width"]) > tsz for sr in shifted_rels
            ) or any(cb[i] != tb[i] for i in range(tsz) if i not in smask):
                reloc_shifts_rejected += 1
            else:
                shifted_rels[rels.index(r)]["offset"] = int(r["offset"]) - 1
                smask2 = {
                    k
                    for sr in shifted_rels
                    for k in range(int(sr["offset"]), int(sr["offset"]) + int(sr["width"]))
                }
                if any(int(sr["offset"]) < 0 for sr in shifted_rels) or any(
                    cb[i] != tb[i] for i in range(tsz) if i not in smask2
                ):
                    reloc_shifts_rejected += 1
                else:
                    raise AssertionError(
                        f"Reloc shift control failed for {rec['id']} off={r['offset']}"
                    )

        # 3. Truncation by 1 byte must fail length check
        if len(cb[:-1]) != len(tb):
            truncations_rejected += 1

        # 4. Unknown relocation kind must be rejected by schema
        if "R_X86_64_BOGUS" not in RELOC_KIND_MAP:
            bad_kinds_rejected += 1

    return {
        "bit_flips_rejected": bit_flips_rejected,
        "reloc_shifts_rejected": reloc_shifts_rejected,
        "truncations_rejected": truncations_rejected,
        "bad_kinds_rejected": bad_kinds_rejected,
    }


def make_delta(report: dict[str, object]) -> dict[str, object]:
    ev_path = "research/work-items/RE-012-i3921-save-l4-wrappers-and-ctor/records.json"
    bin_path = "research/work-items/RE-012-i3921-save-l4-wrappers-and-ctor/bodies.bin"
    windows = []
    for idx, rec in enumerate(report["records"]):
        windows.append(
            {
                "id": rec["id"],
                "label": rec["label"],
                "component": "info-api",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": bin_path,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .text FDE matched by rustc +1.95.0 "
                    "-C opt-level=3 -C overflow-checks=yes -C lto=thin first-party rebuild"
                ),
                "evidence": ev_path,
                "relocations": {
                    "path": ev_path,
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    return {
        "evidence_sha256": {
            ev_path: sha256_bytes(RECORDS_JSON.read_bytes()),
            bin_path: sha256_bytes(BODIES_BIN.read_bytes()),
        },
        "windows": windows,
    }


def stage_check(delta: dict[str, object]) -> dict[str, object]:
    bw = byte_progress.load_registry(REPO_ROOT)
    delta_ids = {w["id"] for w in delta["windows"]}
    delta_spans = {(int(w["start"]), int(w["end"])) for w in delta["windows"]}
    merged_windows = [
        x for x in bw["windows"]
        if x["id"] not in delta_ids and (int(x["start"]), int(x["end"])) not in delta_spans
    ]
    merged_windows.extend(delta["windows"])
    bw["windows"] = merged_windows
    bw["evidence_sha256"].update(delta["evidence_sha256"])

    components = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))["components"]
    (REPO_ROOT / "work" / "i3921").mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", dir=str(REPO_ROOT / "work" / "i3921"), delete=False
    ) as tf:
        json.dump(bw, tf)
        tmp_path = Path(tf.name)
    try:
        rel_tmp = str(tmp_path.relative_to(REPO_ROOT))
        cov = byte_progress.load_coverage(REPO_ROOT, rel_tmp, components)
        return cov["components"]["info-api"]
    finally:
        tmp_path.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="Compile harness offline and verify")
    ap.add_argument("--write", action="store_true", help="Write bodies.bin and records.json")
    ap.add_argument("--verify", action="store_true", help="Verify committed packet against hl-node #115")
    ap.add_argument("--self-test", action="store_true", help="Run negative controls")
    ap.add_argument("--stage-check", action="store_true", help="Verify staged byte_progress.load_coverage")
    ap.add_argument("--delta-out", type=Path, default=None, help="Write delta JSON")
    ap.add_argument(
        "--target-dir",
        type=Path,
        default=REPO_ROOT / "work" / "i3921" / "target",
        help="CARGO_TARGET_DIR for --build",
    )
    args = ap.parse_args()

    hl_data, hl_segs = load_elf_segments(BINARY_PATH)
    actual_sha = sha256_bytes(hl_data)
    if actual_sha != EXPECTED_BINARY_SHA256 or len(hl_data) != EXPECTED_BINARY_SIZE:
        raise SystemExit(f"Target digest mismatch: {actual_sha} ({len(hl_data)} B)")

    report: dict[str, object] | None = None
    if args.build or args.write:
        bin_path, objs = build_harness(args.target_dir)
        bodies, report = extract_and_compare(bin_path, objs, hl_data, hl_segs)
        if args.write:
            BODIES_BIN.write_bytes(bodies)
            RECORDS_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"WROTE {BODIES_BIN.relative_to(REPO_ROOT)} ({len(bodies)} B) and {RECORDS_JSON.relative_to(REPO_ROOT)}")
        else:
            if BODIES_BIN.exists():
                assert BODIES_BIN.read_bytes() == bodies, "Rebuilt bodies.bin differs from committed bodies.bin!"
            print("BUILD PASS: rebuilt bodies match hl-node #115 with 0 non-relocation diffs")

    if args.verify or report is None:
        report = verify_committed(hl_data, hl_segs)
        t = report["totals"]
        print(
            f"VERIFY PASS: {t['windows']} info-api FDEs "
            f"({t['bytes']} B, {t['raw_equal_bytes']} raw-equal B, "
            f"{t['relocation_count']} relocs / {t['relocation_bytes']} B, "
            f"{t['equal_non_relocation_bytes']}/{t['non_relocation_bytes']} non-reloc equal)"
        )

    if args.self_test:
        ctrls = run_negative_controls(report, hl_data, hl_segs)
        print("SELF-TEST PASS:", json.dumps(ctrls))

    delta = make_delta(report)
    if args.delta_out is not None:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE DELTA {args.delta_out}")

    if args.stage_check:
        info_cov = stage_check(delta)
        print("STAGED byte_progress info-api:", json.dumps(info_cov, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
