#!/usr/bin/env python3
"""Verify 7 Node #115 storage reference-fix windows (3,008 B, 136/140 non-cell fields equal).

Rebuilds the self-contained, repo-vendored Rust harness under an empty CARGO_HOME
with rustc 1.95.0 (--offline --locked), runs its Rust behavior unit tests, grades
all 7 windows field-by-field with RE-009-i3910-storage-reference-check/refs.py,
and checks both compiled source negative controls and pinned-record mutations.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HARNESS = HERE / "harness"
RECORDS_PATH = HERE / "records.json"
BODIES_PATH = HERE / "bodies.bin"
MANIFEST_PATH = HERE / "MANIFEST.sha256"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path[:0] = [
    str(REPO / "tools"),
    str(REPO / "research" / "work-items" / "RE-009-i3910-storage-reference-check"),
]

import byte_progress  # noqa: E402
import refs  # noqa: E402

WINDOW_SPECS = [
    {
        "id": "node115-i3910-ref-fix-checkpoint-shard-1692ca0",
        "start": 0x1692CA0,
        "end": 0x1692FE9,
        "label": "db/src/db_hub.rs DbHub::checkpoint_shard (refs fixed: 33/36 non-cell + 3 cell)",
        "expected_equal": 33,
        "expected_non_cell": 36,
        "expected_cell": 3,
        "baseline_equal": 26,
    },
    {
        "id": "node115-i3910-ref-fix-write-marker-1696b10",
        "start": 0x1696B10,
        "end": 0x1696B90,
        "label": "db/src/db_home.rs write_checkpoint_complete_marker (6/6 equal)",
        "expected_equal": 6,
        "expected_non_cell": 6,
        "expected_cell": 0,
        "baseline_equal": 3,
    },
    {
        "id": "node115-i3910-ref-fix-marker-path-1696b90",
        "start": 0x1696B90,
        "end": 0x1696D23,
        "label": "db/src/db_home.rs checkpoint_complete_marker (18/18 equal)",
        "expected_equal": 18,
        "expected_non_cell": 18,
        "expected_cell": 0,
        "baseline_equal": 18,
    },
    {
        "id": "node115-i3910-ref-fix-shard-display-1696db0",
        "start": 0x1696DB0,
        "end": 0x1696DFE,
        "label": "db/src/rocks_db.rs <RocksDbShard as Display>::fmt (6/6 equal)",
        "expected_equal": 6,
        "expected_non_cell": 6,
        "expected_cell": 0,
        "baseline_equal": 6,
    },
    {
        "id": "node115-i3910-ref-fix-json-from-str-err-422ebf0",
        "start": 0x422EBF0,
        "end": 0x422ECB5,
        "label": "base/src/fu.rs serde_json::from_str error closure (11/12 equal)",
        "expected_equal": 11,
        "expected_non_cell": 12,
        "expected_cell": 0,
        "baseline_equal": 8,
    },
    {
        "id": "node115-i3910-ref-fix-check-home-evm-44699c0",
        "start": 0x44699C0,
        "end": 0x4469BD8,
        "label": "db/src/db_home.rs:85:13 check_home<EvmHome> (25/25 equal)",
        "expected_equal": 25,
        "expected_non_cell": 25,
        "expected_cell": 0,
        "baseline_equal": 24,
    },
    {
        "id": "node115-i3910-ref-fix-check-home-core-5a007c0",
        "start": 0x5A007C0,
        "end": 0x5A00AF9,
        "label": "db/src/db_home.rs:85:13 check_home<CoreHome> (37/37 non-cell + 1 cell)",
        "expected_equal": 37,
        "expected_non_cell": 37,
        "expected_cell": 1,
        "baseline_equal": 36,
    },
]

SPEC_BY_START = {spec["start"]: spec for spec in WINDOW_SPECS}
WANTED_STARTS = [spec["start"] for spec in WINDOW_SPECS]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cargo_cmd() -> list[str]:
    res = subprocess.run(
        ["cargo", "+1.95.0", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        return ["cargo", "+1.95.0"]
    res = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=True)
    require("1.95.0" in res.stdout, f"expected rustc 1.95.0, got: {res.stdout.strip()}")
    return ["cargo"]


def rustc_version() -> str:
    cmd = cargo_cmd()
    if len(cmd) == 2:
        res = subprocess.run(["rustc", "+1.95.0", "-Vv"], capture_output=True, text=True, check=True)
    else:
        res = subprocess.run(["rustc", "-Vv"], capture_output=True, text=True, check=True)
    return res.stdout.splitlines()[0].strip()


def select_c_compiler(env: dict[str, str]) -> None:
    """Avoid GCC 16 ICE on vendored jemalloc C sources while keeping Ubuntu GCC default."""
    if env.get("CC"):
        return
    gcc = shutil.which("gcc")
    clang = shutil.which("clang")
    if gcc and clang:
        out = subprocess.run([gcc, "-dumpversion"], capture_output=True, text=True, check=False)
        if out.returncode == 0:
            m = re.match(r"(\d+)", out.stdout.strip())
            if m and int(m.group(1)) >= 16:
                env["CC"] = clang


def normalize_compiled(ref: dict) -> dict:
    """Normalize checkout-path-dependent fields in refs.compiled records."""
    out = copy.deepcopy(ref)
    if "location" in out:
        path, line, col = out["location"]
        out["location"] = [refs.path_tail(path), line, col]
    if "function" in out:
        out["function"] = refs.plain(out["function"])
    return out


def build_workspace(
    target_dir: Path,
    cargo_home: Path,
    extra_args: list[str] | None = None,
) -> Path:
    cargo_home.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    select_c_compiler(env)

    base_cmd = cargo_cmd()
    build_cmd = base_cmd + [
        "build",
        "-j4",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(HARNESS / "Cargo.toml"),
    ]
    if extra_args:
        build_cmd.extend(extra_args)
    subprocess.run(build_cmd, env=env, check=True)
    return target_dir / "release" / "deps"


def run_rust_unit_tests(target_dir: Path, cargo_home: Path) -> None:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    select_c_compiler(env)
    test_cmd = cargo_cmd() + [
        "test",
        "-j4",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(HARNESS / "Cargo.toml"),
    ]
    subprocess.run(test_cmd, env=env, check=True)


def grade_deps(deps_dir: Path, target: refs.Target, library, wanted: list[int]) -> list[dict]:
    rows = refs.windows(deps_dir, target, wanted, library)
    for r in rows:
        r["harness"] = "storage-reference-fixes"
    return refs.best(rows)


def assemble_records_and_bodies(graded: list[dict], target: refs.Target) -> tuple[dict, bytes]:
    require(len(graded) == len(WINDOW_SPECS), f"expected {len(WINDOW_SPECS)} windows, got {len(graded)}")
    bodies = bytearray()
    records = []
    totals: Counter[str] = Counter()

    for row in graded:
        start = int(row["start"], 16)
        spec = SPEC_BY_START[start]
        length = spec["end"] - start
        require(row["bytes"] == length, f"{start:#x}: length {row['bytes']} != {length}")

        placed = bytes.fromhex(row["body"])
        require(len(placed) == length, f"{start:#x}: placed body len {len(placed)} != {length}")

        target_body = target.elf.body(start, length)
        relocs = [
            {
                "offset": int(f["offset"]),
                "kind": int(f["kind"]),
                "addend": int(f["delta"]) - 4,
                "width": 4,
            }
            for f in row["fields"]
        ]
        cmp = byte_progress.compare(target_body, placed, relocs)
        require(
            cmp["non_relocation_difference_offsets"] == [],
            f"{start:#x}: non-reloc diffs {cmp['non_relocation_difference_offsets']}",
        )

        counts = Counter(f["class"] for f in row["fields"])
        eq = sum(v for k, v in counts.items() if k in refs.SAME)
        cell = counts.get("cell", 0)
        non_cell = len(row["fields"]) - cell
        require(
            eq == spec["expected_equal"] and non_cell == spec["expected_non_cell"] and cell == spec["expected_cell"],
            f"{start:#x}: got {eq}/{non_cell} (+{cell} cell), expected "
            f"{spec['expected_equal']}/{spec['expected_non_cell']} (+{spec['expected_cell']} cell): {dict(counts)}",
        )
        totals.update(counts)

        offset = len(bodies)
        bodies.extend(placed)

        norm_fields = []
        for f in row["fields"]:
            norm_fields.append(
                {
                    "offset": int(f["offset"]),
                    "kind": int(f["kind"]),
                    "width": 4,
                    "delta": int(f["delta"]),
                    "to": f["to"],
                    "class": f["class"],
                    "compiled": normalize_compiled(f["compiled"]),
                }
            )

        records.append(
            {
                "id": spec["id"],
                "component": "storage",
                "target": "node115",
                "label": spec["label"],
                "start": start,
                "end": spec["end"],
                "bytes": length,
                "symbol": refs.plain(row["symbol"]),
                "masked_body_sha256": row["sha256"],
                "source_body_sha256": sha256_bytes(placed),
                "target_body_sha256": sha256_bytes(target_body),
                "body_offset": offset,
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "equal_fields": eq,
                "non_cell_fields": non_cell,
                "cell_fields": cell,
                "baseline_equal_fields": spec["baseline_equal"],
                "class_counts": dict(sorted(counts.items())),
                "fields": norm_fields,
            }
        )

    bodies_bytes = bytes(bodies)
    doc = {
        "schema": "node115-storage-reference-fixes-v1",
        "target_binary": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "rustc": rustc_version(),
        "bodies_file": "bodies.bin",
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "window_count": len(records),
        "total_bytes": len(bodies_bytes),
        "total_equal_fields": sum(v for k, v in totals.items() if k in refs.SAME),
        "total_non_cell_fields": sum(v for k, v in totals.items() if k != "cell"),
        "total_cell_fields": totals.get("cell", 0),
        "baseline_equal_fields": sum(s["baseline_equal"] for s in WINDOW_SPECS if s["baseline_equal"] is not None),
        "baseline_window_count": sum(1 for s in WINDOW_SPECS if s["baseline_equal"] is not None),
        "class_totals": dict(sorted(totals.items())),
        "windows": records,
    }
    return doc, bodies_bytes


def verify_pinned_records(doc: dict, bodies: bytes, target: refs.Target) -> None:
    require(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    require(doc["target_size"] == TARGET_SIZE, "target_size mismatch")
    require(doc["bodies_sha256"] == sha256_bytes(bodies), "bodies.bin sha256 mismatch")
    require(doc["window_count"] == len(WINDOW_SPECS), "window_count mismatch")
    require(len(doc["windows"]) == len(WINDOW_SPECS), "windows length mismatch")

    seen = set()
    for w in doc["windows"]:
        start = w["start"]
        end = w["end"]
        require(isinstance(start, int) and isinstance(end, int), "start/end must be ints")
        require(start not in seen, f"duplicate window {start:#x}")
        seen.add(start)
        spec = SPEC_BY_START[start]
        length = end - start
        require(length == w["bytes"] == spec["end"] - spec["start"], f"{start:#x}: byte length mismatch")

        placed = bodies[w["body_offset"] : w["body_offset"] + length]
        require(len(placed) == length, f"{start:#x}: truncated body slice")
        require(sha256_bytes(placed) == w["source_body_sha256"], f"{start:#x}: source_body_sha256 mismatch")

        target_body = target.elf.body(start, length)
        require(sha256_bytes(target_body) == w["target_body_sha256"], f"{start:#x}: target_body_sha256 mismatch")

        relocs = []
        for f in w["fields"]:
            require(isinstance(f["offset"], int) and isinstance(f["kind"], int) and f["width"] == 4, "bad reloc types")
            relocs.append({"offset": f["offset"], "kind": f["kind"], "addend": int(f["delta"]) - 4, "width": 4})
            # Re-verify destination and class directly against Node #115 via refs.Target + refs.judge
            to, imported = target.destination(start, f["offset"], f["kind"], f["delta"])
            expected_to = imported or hex(to)
            require(f["to"] == expected_to, f"{start:#x}+{f['offset']:#x}: to {f['to']} != {expected_to}")
            rejudged = refs.judge(target, start, f)
            require(rejudged == f["class"], f"{start:#x}+{f['offset']:#x}: class {f['class']} != {rejudged}")

        cmp = byte_progress.compare(target_body, placed, relocs)
        require(cmp["non_relocation_difference_offsets"] == [], f"{start:#x}: non-reloc diff in pinned body")
        require(cmp["raw_equal_bytes"] == w["raw_equal_bytes"], f"{start:#x}: raw_equal_bytes mismatch")

        counts = Counter(f["class"] for f in w["fields"])
        eq = sum(v for k, v in counts.items() if k in refs.SAME)
        cell = counts.get("cell", 0)
        non_cell = len(w["fields"]) - cell
        require(
            eq == spec["expected_equal"] and non_cell == spec["expected_non_cell"] and cell == spec["expected_cell"],
            f"{start:#x}: pinned class count mismatch",
        )


def run_mutation_controls(doc: dict, bodies: bytes, target: refs.Target) -> None:
    """Verify negative byte-mutation and field-corruption controls are rejected."""
    # 1. Flip a non-relocation machine-code byte in the first window (offset 0, push r15/r14)
    mut_bodies = bytearray(bodies)
    mut_bodies[0] ^= 0xFF
    mut_doc = copy.deepcopy(doc)
    mut_doc["bodies_sha256"] = sha256_bytes(bytes(mut_bodies))
    mut_doc["windows"][0]["source_body_sha256"] = sha256_bytes(bytes(mut_bodies[: mut_doc["windows"][0]["bytes"]]))
    try:
        verify_pinned_records(mut_doc, bytes(mut_bodies), target)
    except RuntimeError:
        pass
    else:
        raise RuntimeError("mutation control 1 (body byte flip) was not rejected")

    # 2. Corrupt the panic location line in 0x1696b10 (+0x24: base/src/fu.rs:256:23 -> 255:23)
    mut_doc2 = copy.deepcopy(doc)
    w_marker = next(w for w in mut_doc2["windows"] if w["start"] == 0x1696B10)
    f_loc = next(f for f in w_marker["fields"] if f["offset"] == 0x24)
    f_loc["compiled"]["location"][1] = 255
    try:
        verify_pinned_records(mut_doc2, bodies, target)
    except RuntimeError:
        pass
    else:
        raise RuntimeError("mutation control 2 (location line tamper) was not rejected")

    # 3. Revert 0x5a007c0 +0x2bf string back to buggy "db_home contains db_bundle {}"
    mut_doc3 = copy.deepcopy(doc)
    w_core = next(w for w in mut_doc3["windows"] if w["start"] == 0x5A007C0)
    f_str = next(f for f in w_core["fields"] if f["offset"] == 0x2BF)
    f_str["compiled"]["data"] = "1b64625f686f6d6520636f6e7461696e732064625f62756e646c6520c000"
    try:
        verify_pinned_records(mut_doc3, bodies, target)
    except RuntimeError:
        pass
    else:
        raise RuntimeError("mutation control 3 (bundle string tamper) was not rejected")

    # 4. Revert 0x422ebf0 +0x33 string back to buggy "savep {}: {}"
    mut_doc4 = copy.deepcopy(doc)
    w_json = next(w for w in mut_doc4["windows"] if w["start"] == 0x422EBF0)
    f_jstr = next(f for f in w_json["fields"] if f["offset"] == 0x33)
    f_jstr["compiled"]["data"] = "06736176657020c0023a20c000"
    try:
        verify_pinned_records(mut_doc4, bodies, target)
    except RuntimeError:
        pass
    else:
        raise RuntimeError("mutation control 4 (json string tamper) was not rejected")


def run_source_negative_controls(
    base_target_dir: Path,
    cargo_home: Path,
    target: refs.Target,
    library,
) -> None:
    """Recompile with each bug re-introduced and prove refs.py catches every one."""
    controls = [
        ("neg_touch_loc", "home_probe", 0x1696B10, 0x24, "position"),
        ("neg_bundle_msg", "home_probe", 0x5A007C0, 0x2BF, "other"),
        ("neg_savep_msg", "json_err_probe", 0x422EBF0, 0x33, "other"),
    ]
    for feat, bin_name, start_va, field_off, expected_bad_class in controls:
        # Remove only the binary's saved .o files so tikv-jemalloc-sys stays cached!
        deps = base_target_dir / "release" / "deps"
        for old in deps.glob(f"{bin_name}*"):
            if old.is_file():
                old.unlink()
        build_workspace(
            base_target_dir,
            cargo_home,
            extra_args=["--bin", bin_name, "--features", feat],
        )
        graded = grade_deps(deps, target, library, [start_va])
        require(len(graded) == 1, f"source control {feat}: expected window {start_va:#x} to compile")
        field = next((f for f in graded[0]["fields"] if f["offset"] == field_off), None)
        require(field is not None, f"source control {feat}: missing field {field_off:#x}")
        require(
            field["class"] == expected_bad_class,
            f"source control {feat}: expected {start_va:#x}+{field_off:#x} class "
            f"{expected_bad_class!r}, got {field['class']!r}",
        )
        print(f"SOURCE NEGATIVE CONTROL PASS: {feat} -> {start_va:#x}+{field_off:#x} downgraded to {field['class']}")


def compare_docs(pinned: dict, rebuilt: dict) -> None:
    keys = [
        "schema",
        "target_binary",
        "target_size",
        "target_sha256",
        "bodies_sha256",
        "window_count",
        "total_bytes",
        "total_equal_fields",
        "total_non_cell_fields",
        "total_cell_fields",
        "baseline_equal_fields",
        "class_totals",
        "windows",
    ]
    for k in keys:
        require(pinned[k] == rebuilt[k], f"rebuilt records.json mismatch on key {k!r}")


def main() -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument("--write", action="store_true", help="Build and write records.json + bodies.bin")
    ap.add_argument("--check", action="store_true", help="Rebuild cleanly and verify against pinned records.json + bodies.bin")
    ap.add_argument("--double-build", action="store_true", help="With --check, rebuild in two fresh target dirs and assert identical bodies.bin")
    ap.add_argument("--verify-pinned", action="store_true", help="Verify pinned records.json + bodies.bin + mutation controls without rebuilding")
    ap.add_argument("--skip-source-neg", action="store_true", help="Skip compiled source negative controls during --check")
    args = ap.parse_args()

    if not (args.write or args.check or args.verify_pinned):
        args.check = True

    target_path = REPO / TARGET_REL
    require(target_path.is_file(), f"missing target binary {target_path}")
    require(target_path.stat().st_size == TARGET_SIZE, "unexpected target binary size")
    require(sha256_bytes(target_path.read_bytes()) == TARGET_SHA256, "unexpected target binary sha256")

    target = refs.Target()

    if args.verify_pinned:
        pinned_doc = json.loads(RECORDS_PATH.read_text())
        pinned_bodies = BODIES_PATH.read_bytes()
        verify_pinned_records(pinned_doc, pinned_bodies, target)
        run_mutation_controls(pinned_doc, pinned_bodies, target)
        print(
            f"PINNED VERIFY PASS: {pinned_doc['window_count']} windows ({pinned_doc['total_bytes']} B), "
            f"{pinned_doc['total_equal_fields']}/{pinned_doc['total_non_cell_fields']} non-cell equal "
            f"(+{pinned_doc['total_cell_fields']} cell), baseline {pinned_doc['baseline_equal_fields']}, "
            f"bodies.bin {pinned_doc['bodies_sha256'][:16]}..."
        )
        return 0

    library = refs.placer.library()

    if args.write:
        with tempfile.TemporaryDirectory(prefix="hl115_s2_ref_write_") as tmp:
            td = Path(tmp)
            deps = build_workspace(td / "target", td / "cargo_home")
            graded = grade_deps(deps, target, library, WANTED_STARTS)
            doc, bodies = assemble_records_and_bodies(graded, target)
            verify_pinned_records(doc, bodies, target)
            run_mutation_controls(doc, bodies, target)
            BODIES_PATH.write_bytes(bodies)
            RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n")
            print(
                f"WROTE {RECORDS_PATH.name} + {BODIES_PATH.name}: "
                f"{doc['window_count']} windows ({doc['total_bytes']} B), "
                f"{doc['total_equal_fields']}/{doc['total_non_cell_fields']} non-cell equal "
                f"(+{doc['total_cell_fields']} cell), bodies_sha256={doc['bodies_sha256']}"
            )
            run_rust_unit_tests(td / "target", td / "cargo_home")
            if not args.skip_source_neg:
                run_source_negative_controls(td / "target", td / "cargo_home", target, library)

    if args.check:
        pinned_doc = json.loads(RECORDS_PATH.read_text())
        pinned_bodies = BODIES_PATH.read_bytes()
        verify_pinned_records(pinned_doc, pinned_bodies, target)
        run_mutation_controls(pinned_doc, pinned_bodies, target)

        with tempfile.TemporaryDirectory(prefix="hl115_s2_ref_chk1_") as tmp1:
            td1 = Path(tmp1)
            deps1 = build_workspace(td1 / "target", td1 / "cargo_home")
            graded1 = grade_deps(deps1, target, library, WANTED_STARTS)
            doc1, bodies1 = assemble_records_and_bodies(graded1, target)
            require(bodies1 == pinned_bodies, "rebuilt bodies.bin differs from pinned bodies.bin")
            compare_docs(pinned_doc, doc1)
            run_rust_unit_tests(td1 / "target", td1 / "cargo_home")

            if args.double_build:
                with tempfile.TemporaryDirectory(prefix="hl115_s2_ref_chk2_") as tmp2:
                    td2 = Path(tmp2)
                    deps2 = build_workspace(td2 / "target", td2 / "cargo_home")
                    graded2 = grade_deps(deps2, target, library, WANTED_STARTS)
                    doc2, bodies2 = assemble_records_and_bodies(graded2, target)
                    require(bodies2 == bodies1, "double-build bodies.bin non-deterministic")
                    compare_docs(doc1, doc2)
                    print(f"DOUBLE-BUILD DETERMINISM PASS: bodies_sha256={doc2['bodies_sha256']}")

            if not args.skip_source_neg:
                run_source_negative_controls(td1 / "target", td1 / "cargo_home", target, library)

        print(
            f"CHECK PASS: {doc1['window_count']} windows ({doc1['total_bytes']} B), "
            f"{doc1['total_equal_fields']}/{doc1['total_non_cell_fields']} non-cell equal "
            f"(+{doc1['total_cell_fields']} cell), baseline {doc1['baseline_equal_fields']}, "
            f"bodies_sha256={doc1['bodies_sha256']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
