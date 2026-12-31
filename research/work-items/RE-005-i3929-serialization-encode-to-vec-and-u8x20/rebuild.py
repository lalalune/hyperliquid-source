#!/usr/bin/env python3
"""Offline verifier and deterministic builder for 7 new node #115 serialization FDEs (+2,075 B)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
REL_BODIES = "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/bodies.bin"
REL_RECORDS = "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

TARGETS = [
    (
        0x232BC10,
        0x232BD57,
        "node115-fp-i3929-serialization-enc-to-vec-232bc10",
        "encode_to_vec_val",
        "serialization bincode_fork::encode_to_vec::<&T, Configuration> (CGU 1 spilled &T, 0x232bc10)",
    ),
    (
        0x2787FD0,
        0x2788046,
        "node115-fp-i3929-serialization-enc-u8x20-vec-2787fd0",
        "encode_u8_array",
        "serialization bincode_fork <[u8; 20] as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> (CGU 1, 0x2787fd0)",
    ),
    (
        0x5822F70,
        0x58230B7,
        "node115-fp-i3929-serialization-enc-to-vec-5822f70",
        "encode_to_vec_val",
        "serialization bincode_fork::encode_to_vec::<&T, Configuration> (CGU 2 spilled &T #1, 0x5822f70)",
    ),
    (
        0x58230C0,
        0x5823207,
        "node115-fp-i3929-serialization-enc-to-vec-58230c0",
        "encode_to_vec_val",
        "serialization bincode_fork::encode_to_vec::<&T, Configuration> (CGU 2 spilled &T #2, 0x58230c0)",
    ),
    (
        0x5823480,
        0x58235C7,
        "node115-fp-i3929-serialization-enc-to-vec-5823480",
        "encode_to_vec_val",
        "serialization bincode_fork::encode_to_vec::<&T, Configuration> (CGU 2 spilled &T #3, 0x5823480)",
    ),
    (
        0x5823750,
        0x5823892,
        "node115-fp-i3929-serialization-enc-to-vec-5823750",
        "encode_to_vec_ref",
        "serialization bincode_fork::encode_to_vec::<&T, Configuration> (CGU 2 direct &T, 0x5823750)",
    ),
    (
        0x58241F0,
        0x5824337,
        "node115-fp-i3929-serialization-enc-to-vec-58241f0",
        "encode_to_vec_val",
        "serialization bincode_fork::encode_to_vec::<&T, Configuration> (CGU 2 spilled &T #4, 0x58241f0)",
    ),
]


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise AssertionError(f"VA {hex(va)} not mapped")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.is_file():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def compile_templates(jemalloc_deps: Path | None = None, target_dir: Path | None = None) -> tuple[dict, str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="hl-ser-enc2vec-") as tmp:
        root = Path(tmp)
        rlib = root / "libbincode_fork.rlib"
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name=bincode_fork", "--crate-type=rlib",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "embed-bitcode=yes",
                "-o", str(rlib), str(PACKET_DIR / "bincode_fork.rs"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        caller_o = root / "caller_a.o"
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--emit=obj",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "relocation-model=pic",
                "--extern", f"bincode_fork={rlib}",
                "-o", str(caller_o), str(PACKET_DIR / "caller_a.rs"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        app_objs: list[Path] = []
        if jemalloc_deps is not None:
            jems = sorted(jemalloc_deps.glob("libtikv_jemallocator-*.rlib"))
            if not jems:
                raise AssertionError(f"no libtikv_jemallocator-*.rlib in {jemalloc_deps}")
            app_out = root / "app_out"
            app_out.mkdir()
            subprocess.run(
                [
                    "rustc", "+1.95.0", "--edition=2021", "--crate-name=app", "--crate-type=bin",
                    "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps",
                    "-L", f"dependency={jemalloc_deps}", "-L", f"dependency={root}",
                    "--extern", f"bincode_fork={rlib}",
                    "--extern", f"tikv_jemallocator={jems[0]}",
                    str(PACKET_DIR / "app.rs"), "-o", str(app_out / "app"),
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            app_objs = sorted(app_out.glob("app*.o"))
        else:
            ws = root / "ws"
            (ws / "bincode_fork/src").mkdir(parents=True)
            (ws / "app/src").mkdir(parents=True)
            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["bincode_fork", "app"]\nresolver = "2"\n\n'
                '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\n',
                encoding="utf-8",
            )
            (ws / "bincode_fork/Cargo.toml").write_text(
                '[package]\nname = "bincode_fork"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (ws / "app/Cargo.toml").write_text(
                '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nbincode_fork = { path = "../bincode_fork" }\n'
                'tikv-jemallocator = "=0.6.0"\n',
                encoding="utf-8",
            )
            (ws / "bincode_fork/src/lib.rs").write_text((PACKET_DIR / "bincode_fork.rs").read_text(encoding="utf-8"), encoding="utf-8")
            (ws / "app/src/main.rs").write_text((PACKET_DIR / "app.rs").read_text(encoding="utf-8"), encoding="utf-8")
            tdir = target_dir if target_dir is not None else (ws / "target")
            deps = tdir / "release/deps"
            if deps.exists():
                for old in deps.glob("app-*.o"):
                    old.unlink()
            env = os.environ.copy()
            env["CARGO_TARGET_DIR"] = str(tdir)
            env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
            env["RUSTFLAGS"] = "-C save-temps"
            subprocess.run(
                ["cargo", "+1.95.0", "build", "--offline", "--release", "--manifest-path", str(ws / "Cargo.toml")],
                env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            app_objs = sorted(deps.glob("app-*.o"))

        found: dict[str, tuple[str, bytes, list[dict]]] = {}
        for obj in [caller_o, *app_objs]:
            for syms, cb, rels in object_functions(obj.read_bytes()):
                sym = syms[0] if syms else ""
                if not sym or "bincode_fork" not in sym:
                    continue
                if sym.startswith(("_ZN4core", "_ZN5alloc", "_ZN3std")):
                    continue
                rel_dicts = [{"offset": r[0], "type": r[1], "addend": r[2], "width": 4} for r in rels]
                for key in ("encode_u8_array", "encode_to_vec_ref", "encode_to_vec_val"):
                    if key in sym and key not in found:
                        found[key] = (sym, cb, rel_dicts)
        for key in ("encode_u8_array", "encode_to_vec_ref", "encode_to_vec_val"):
            if key not in found:
                raise AssertionError(f"missing compiled template {key}")
        return found, rustc_ver


def generate(delta_out: Path | None = None, jemalloc_deps: Path | None = None, target_dir: Path | None = None):
    data, secs = load_binary()
    fdes = load_fde_map()
    templates, rustc_ver = compile_templates(jemalloc_deps=jemalloc_deps, target_dir=target_dir)

    bodies = bytearray()
    records = []
    windows = []
    total_bytes = 0
    total_raw = 0
    total_relocs = 0

    for idx, (start, end, wid, tkey, label) in enumerate(TARGETS):
        if fdes and fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch for {hex(start)}: expected {hex(end)}, got {hex(fdes.get(start, 0))}")
        tb = data[va_to_off(secs, start) : va_to_off(secs, end)]
        sym, cb, rels = templates[tkey]
        if len(cb) != len(tb):
            raise AssertionError(f"{wid}: compiled len {len(cb)} != target len {len(tb)}")
        cmp_res = compare(cb, tb, rels)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"{wid}: non-relocation diffs {cmp_res['non_relocation_difference_offsets']}")

        offset = len(bodies)
        bodies.extend(cb)
        total_bytes += len(tb)
        total_raw += cmp_res["raw_equal_bytes"]
        total_relocs += len(rels)

        records.append({
            "id": wid,
            "label": label,
            "template": tkey,
            "symbol": sym,
            "start": start,
            "end": end,
            "start_hex": hex(start),
            "end_hex": hex(end),
            "length": len(tb),
            "source_offset": offset,
            "target_body_sha256": sha256_bytes(tb),
            "source_body_sha256": sha256_bytes(cb),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_count": len(rels),
            "relocation_qualified": True,
            "non_relocation_diffs": 0,
            "relocations": rels,
        })
        windows.append({
            "id": wid,
            "label": label,
            "component": "serialization",
            "target": "node115",
            "start": start,
            "end": end,
            "target_body_sha256": sha256_bytes(tb),
            "source": {
                "path": REL_BODIES,
                "encoding": "binary",
                "offset": offset,
                "length": len(cb),
                "body_sha256": sha256_bytes(cb),
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": (
                "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
                "-C opt-level=3 -C overflow-checks=yes clean-room bincode_fork rebuild"
            ),
            "evidence": REL_RECORDS,
            "relocations": {
                "path": REL_RECORDS,
                "pointer": ["records", idx, "relocations"],
            },
        })

    bodies_bytes = bytes(bodies)
    BODIES_PATH.write_bytes(bodies_bytes)
    doc = {
        "schema_version": 1,
        "work_item": "RE-005-i3929-serialization-encode-to-vec-and-u8x20",
        "component": "serialization",
        "target": {
            "release": "115",
            "path": "artifacts/node/115/hl-node",
            "sha256": EXPECTED_BINARY_SHA256,
            "size": EXPECTED_BINARY_SIZE,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "flags_encode_to_vec": "edition=2021 opt-level=3 overflow-checks=yes lto=thin tikv-jemallocator=0.6.0",
            "flags_u8x20": "edition=2021 opt-level=3 overflow-checks=yes relocation-model=pic",
        },
        "bodies_file": "bodies.bin",
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "summary": {
            "matched_fdes": len(records),
            "matched_bytes": total_bytes,
            "raw_equal_bytes": total_raw,
            "relocation_count": total_relocs,
            "non_relocation_diffs": 0,
        },
        "records": records,
    }
    rec_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    RECORDS_PATH.write_text(rec_text, encoding="utf-8")

    if delta_out is not None:
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta = {
            "evidence_sha256": {
                REL_BODIES: sha256_bytes(bodies_bytes),
                REL_RECORDS: sha256_bytes(rec_text.encode("utf-8")),
            },
            "windows": windows,
        }
        delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Generated {len(records)}/7 serialization FDEs ({total_bytes} B, "
        f"{total_raw} raw-equal B, {total_relocs} relocs, 0 non-reloc diffs)."
    )


def verify(self_test: bool = False) -> dict:
    data, secs = load_binary()
    fdes = load_fde_map()
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    if doc["target"]["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("records.json target sha256 mismatch")
    if sha256_bytes(bodies) != doc["bodies_sha256"]:
        raise AssertionError("bodies.bin sha256 mismatch")
    records = doc["records"]
    if len(records) != len(TARGETS):
        raise AssertionError(f"expected {len(TARGETS)} records, got {len(records)}")

    intervals = []
    tot_b = tot_raw = tot_rels = 0
    bit_flips = shift_rejects = trunc_rejects = 0

    for rec in records:
        start = rec["start"] if isinstance(rec["start"], int) else int(rec["start"], 16)
        end = rec["end"] if isinstance(rec["end"], int) else int(rec["end"], 16)
        length = end - start
        if fdes and fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch at {hex(start)}")
        intervals.append((start, end, rec["id"]))
        tb = data[va_to_off(secs, start) : va_to_off(secs, end)]
        if sha256_bytes(tb) != rec["target_body_sha256"]:
            raise AssertionError(f"{rec['id']}: target_body_sha256 mismatch")
        off = rec["source_offset"]
        cb = bodies[off : off + length]
        if sha256_bytes(cb) != rec["source_body_sha256"]:
            raise AssertionError(f"{rec['id']}: source_body_sha256 mismatch")
        rels = rec["relocations"]
        cmp_res = compare(cb, tb, rels)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"{rec['id']}: verification failed")
        if cmp_res["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise AssertionError(f"{rec['id']}: raw_equal_bytes mismatch")
        tot_b += length
        tot_raw += cmp_res["raw_equal_bytes"]
        tot_rels += len(rels)

        if self_test:
            masked = set()
            for r in rels:
                for k in range(r["offset"], r["offset"] + r.get("width", 4)):
                    masked.add(k)
            # 1. Non-relocation 1-bit flip control for EVERY non-relocation byte
            for pos in range(length):
                if pos in masked:
                    continue
                mut = bytearray(cb)
                mut[pos] ^= 0x01
                mres = compare(bytes(mut), tb, rels)
                if mres["relocation_qualified"]:
                    raise AssertionError(f"{rec['id']}: non-reloc flip at {pos} was not rejected")
                bit_flips += 1
            # 2. +8-byte relocation shift control for EVERY relocation
            for idx_r, r in enumerate(rels):
                bad_rels = [dict(x) for x in rels]
                bad_rels[idx_r]["offset"] = (r["offset"] + 8) % max(1, length - 4)
                if bad_rels[idx_r]["offset"] == r["offset"]:
                    bad_rels[idx_r]["offset"] = (r["offset"] + 1) % max(1, length - 4)
                try:
                    sres = compare(cb, tb, bad_rels)
                    if sres["relocation_qualified"]:
                        raise AssertionError(f"{rec['id']}: shifted reloc {idx_r} was not rejected")
                except ValueError:
                    pass
                shift_rejects += 1
            # 3. Extent truncation control
            try:
                compare(cb[:-1], tb, rels)
                raise AssertionError(f"{rec['id']}: truncated source was not rejected")
            except ValueError:
                trunc_rejects += 1

    intervals.sort()
    for i in range(len(intervals) - 1):
        if intervals[i][1] > intervals[i + 1][0]:
            raise AssertionError(f"internal overlap: {intervals[i]} vs {intervals[i + 1]}")

    summary = {
        "matched_fdes": len(records),
        "matched_bytes": tot_b,
        "raw_equal_bytes": tot_raw,
        "relocation_count": tot_rels,
        "bit_flips_rejected": bit_flips,
        "reloc_shifts_rejected": shift_rejects,
        "truncations_rejected": trunc_rejects,
    }
    print(
        f"PASS: {len(records)}/7 serialization FDEs verified ({tot_b} B total, "
        f"{tot_raw} raw-equal B, {tot_rels} relocations, 0 non-reloc diffs"
        + (
            f"; negative controls rejected: {bit_flips} byte flips, "
            f"{shift_rejects} reloc shifts, {trunc_rejects} truncations"
            if self_test
            else ""
        )
        + ")."
    )
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true", help="rebuild bodies.bin and records.json from Rust sources")
    parser.add_argument("--delta-out", type=Path, help="optional delta JSON path to emit during --generate")
    parser.add_argument("--jemalloc-deps", type=Path, help="optional prebuilt deps dir containing libtikv_jemallocator-*.rlib")
    parser.add_argument("--target-dir", type=Path, help="optional Cargo target dir for offline cargo rebuild")
    parser.add_argument("--self-test", action="store_true", help="run all negative/corruption controls")
    args = parser.parse_args()
    if args.generate:
        generate(delta_out=args.delta_out, jemalloc_deps=args.jemalloc_deps, target_dir=args.target_dir)
    verify(self_test=args.self_test)


if __name__ == "__main__":
    main()
