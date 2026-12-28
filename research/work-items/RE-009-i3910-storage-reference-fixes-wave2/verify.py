#!/usr/bin/env python3
"""RE-009 #3910 Wave 2: fix table-entry (5 windows 100%) and evm-open (2 position diffs -> 0).

Targets Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
parsed strictly as data and never executed.

Usage:
  verify.py                 --check (read-only verification of committed records.json & bodies.bin)
  verify.py --self-test     --check plus 4 record/byte corruption controls (read-only)
  verify.py --rebuild       --self-test plus clean offline rustc 1.95.0 rebuilds, Rust unit tests,
                            and 3 compiled source negative controls (100% read-only; never writes repo)
  verify.py --write         rebuild and write bodies.bin, records.json, comparison.json, MANIFEST.sha256
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REF_CHECK = HERE.parent / "RE-009-i3910-storage-reference-check"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Import reference-check refs first (adds placer & deep paths cleanly)
sys.path.insert(0, str(REF_CHECK))
import refs  # noqa: E402
import placer  # noqa: E402

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TABLE_WINDOWS = [0x3704880, 0x3704e80, 0x3704210, 0x3d9e820, 0x3d47d20]
EVM_WINDOWS = [0x4524660, 0x3d57fc0]
ALL_WINDOWS = TABLE_WINDOWS + EVM_WINDOWS

EXPECTED_SCORES = {
    "0x3704880": (42, 42, 3),  # eq_non_cell, total_non_cell, cell_count
    "0x3704e80": (42, 42, 3),
    "0x3704210": (42, 42, 3),
    "0x3d9e820": (9, 9, 0),
    "0x3d47d20": (14, 14, 0),
    "0x4524660": (44, 45, 0),
    "0x3d57fc0": (5, 5, 0),
}

RECORDS_PATH = HERE / "records.json"
BODIES_PATH = HERE / "bodies.bin"
COMPARISON_PATH = HERE / "comparison.json"
MANIFEST_PATH = HERE / "MANIFEST.sha256"


def require(cond, msg):
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


def load_ref_check_verify():
    spec = importlib.util.spec_from_file_location("ref_check_verify", REF_CHECK / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def select_c_compiler():
    """Avoid GCC 16 ICE on tikv-jemalloc-sys on Arch Linux while keeping Ubuntu GCC 13 default."""
    if os.environ.get("CC"):
        return os.environ["CC"]
    gcc = shutil.which("gcc")
    if gcc:
        out = subprocess.run([gcc, "-dumpversion"], capture_output=True, text=True)
        if out.returncode == 0:
            major = int(out.stdout.strip().split(".")[0])
            if major >= 15 and shutil.which("clang"):
                return "clang"
    return None


def base_cargo_env(cargo_home, target_dir, rustflags, wrapper=None):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", str(Path.home())),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
        "CARGO_HOME": str(cargo_home),
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_INCREMENTAL": "0",
        "RUSTFLAGS": rustflags,
    }
    cc = select_c_compiler()
    if cc:
        env["CC"] = cc
    if wrapper:
        env["RUSTC_WORKSPACE_WRAPPER"] = str(wrapper)
    return env


def run_cmd(cmd, env=None, cwd=None):
    res = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(f"Command failed ({res.returncode}): {' '.join(map(str, cmd))}\n{res.stderr[-2000:]}")
    return res


def extract_staticlib_objs(afile, out_dir):
    members = run_cmd(["ar", "t", str(afile)]).stdout.splitlines()
    objs = [m for m in members if m.endswith(".rcgu.o") and not m.endswith(".no-opt.rcgu.o")]
    require(objs, f"no .rcgu.o in {afile}")
    run_cmd(["ar", "x", str(afile), *objs], cwd=out_dir)
    return sorted(out_dir.glob("*.rcgu.o"))


def extract_bin_objs(deps_dir, prefix, out_dir):
    prefixes = sorted({p.name.split(".")[0] for p in deps_dir.glob(f"{prefix}-*.rcgu.o")})
    # Pick the binary link object group (largest set of .rcgu.o files)
    best_pref = max(prefixes, key=lambda pr: len(list(deps_dir.glob(f"{pr}.*.rcgu.o"))))
    objs = sorted(p for p in deps_dir.glob(f"{best_pref}.*.rcgu.o") if not p.name.endswith(".no-opt.rcgu.o"))
    require(len(objs) >= 10, f"expected >= 10 objs for {prefix}, got {len(objs)}")
    for o in objs:
        (out_dir / o.name).symlink_to(o)
    return sorted(out_dir.glob("*.rcgu.o"))


def build_table_entry(tmp_root, target, lib, extra_cfg=None, cgu_override=None, shared_target=None, tag="pos"):
    cargo_home = tmp_root / f"home_table_{tag}"
    target_dir = shared_target if shared_target is not None else (tmp_root / f"target_table_{tag}")
    obj_dir = tmp_root / f"objs_table_{tag}"
    cargo_home.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)
    env = base_cargo_env(cargo_home, target_dir, "-C save-temps")
    if extra_cfg:
        cmd = [
            "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
            "--manifest-path", str(HERE / "harness/table-entry/Cargo.toml"),
            "-p", "table_app", "--lib", "--", "--cfg", extra_cfg,
        ]
    else:
        cmd = [
            "cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
            "--manifest-path", str(HERE / "harness/table-entry/Cargo.toml"),
            "-p", "table_app",
        ]
    if cgu_override is not None:
        cmd += ["--config", f"profile.release.package.table_app.codegen-units={cgu_override}"]
    run_cmd(cmd, env=env)
    afile = target_dir / "release/libtable_app.a"
    extract_staticlib_objs(afile, obj_dir)
    recs = refs.windows(obj_dir, target, set(TABLE_WINDOWS), lib)
    for r in recs:
        r["harness"] = "storage-reference-fixes-wave2:table-entry"
    bodies = extract_bodies_from_objs(obj_dir, recs)
    return recs, bodies


def build_evm_open(tmp_root, target, lib, extra_cfg=None, shared_target=None, tag="pos"):
    cargo_home = tmp_root / f"home_evm_{tag}"
    target_dir = shared_target if shared_target is not None else (tmp_root / f"target_evm_{tag}")
    obj_dir = tmp_root / f"objs_evm_{tag}"
    cargo_home.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)
    deps_dir = target_dir / "release/deps"
    if deps_dir.exists():
        for old in deps_dir.glob("db-*.rcgu.o"):
            old.unlink()
    rflags = "-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
    if extra_cfg:
        rflags += f" --cfg {extra_cfg}"
    wrapper = HERE / "harness/evm-open/weight.sh"
    env = base_cargo_env(cargo_home, target_dir, rflags, wrapper=wrapper)
    cmd = [
        "cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
        "--manifest-path", str(HERE / "harness/evm-open/Cargo.toml"),
    ]
    run_cmd(cmd, env=env)
    extract_bin_objs(deps_dir, "db", obj_dir)
    recs = refs.windows(obj_dir, target, set(EVM_WINDOWS), lib)
    for r in recs:
        r["harness"] = "storage-reference-fixes-wave2:evm-open"
    bodies = extract_bodies_from_objs(obj_dir, recs)
    return recs, bodies


def extract_bodies_from_objs(obj_dir, recs):
    """Extract raw unlinked compiled function bytes matching each record's masked SHA-256."""
    wanted_by_key = {(r["bytes"], r["sha256"]): r["start"] for r in recs}
    found = {}
    for p in sorted(obj_dir.glob("*.rcgu.o")):
        obj = placer.uc.Object(p.read_bytes())
        for name, kind, sec, value, size in obj.syms:
            if kind != 2 or sec == 0 or size == 0:
                continue
            if not any(sz == size for (sz, _) in wanted_by_key):
                continue
            body = obj.section(sec)[value:value + size]
            rel_offs = sorted(
                at - value for at, (rk, _, _) in obj.relocations(sec).items()
                if value <= at < value + size and rk in placer.KINDS
            )
            masked = refs.raw_equal.closure.masked(body, [(o, 4) for o in rel_offs])
            h = hashlib.sha256(masked).hexdigest()
            start = wanted_by_key.get((size, h))
            if start and start not in found:
                found[start] = body
    return found


def run_rust_unit_tests(tmp_root):
    """Run real Rust unit tests on table_lib (3 tests) and evm-cache (2 tests) offline."""
    total = 0
    for name, manifest, pkg in [
        ("table", HERE / "harness/table-entry/Cargo.toml", "table"),
        ("evm-cache", HERE / "harness/evm-open/Cargo.toml", "evm-cache"),
    ]:
        ch = tmp_root / f"test_home_{name}"
        td = tmp_root / f"test_target_{name}"
        ch.mkdir(parents=True, exist_ok=True)
        env = base_cargo_env(ch, td, "")
        res = run_cmd([
            "cargo", "+1.95.0", "test", "--lib", "--offline", "--locked",
            "--manifest-path", str(manifest), "-p", pkg,
        ], env=env)
        m = re.search(r"test result: ok\. (\d+) passed; 0 failed", res.stdout)
        require(m is not None, f"Rust unit tests failed for {name}:\n{res.stdout}\n{res.stderr}")
        n = int(m.group(1))
        total += n
        print(f"UNIT TEST {name}: {n}/{n} passed")
    require(total == 5, f"expected 5 Rust unit tests, got {total}")
    return total


def score_record(rec):
    non_cell = [f for f in rec["fields"] if f["class"] != "cell"]
    eq = sum(1 for f in non_cell if f["class"] in refs.SAME)
    cells = sum(1 for f in rec["fields"] if f["class"] == "cell")
    return eq, len(non_cell), cells


def assemble_artifacts(recs_by_start, bodies_by_start):
    ordered_recs = []
    blob = bytearray()
    comp_windows = []
    for va in ALL_WINDOWS:
        s = hex(va)
        require(s in recs_by_start, f"missing record for {s}")
        require(s in bodies_by_start, f"missing compiled body for {s}")
        r = recs_by_start[s]
        b = bodies_by_start[s]
        require(len(b) == r["bytes"], f"{s}: body length {len(b)} != {r['bytes']}")
        off = len(blob)
        blob.extend(b)
        eq, nc, cells = score_record(r)
        ordered_recs.append(r)
        comp_windows.append({
            "start": s,
            "bytes": r["bytes"],
            "harness": r["harness"],
            "symbol": r["symbol"],
            "source_offset": off,
            "source_length": len(b),
            "body_sha256": hashlib.sha256(b).hexdigest(),
            "masked_sha256": r["sha256"],
            "equal_non_cell": eq,
            "total_non_cell": nc,
            "cell_fields": cells,
            "position_diffs": sum(1 for f in r["fields"] if f["class"] == "position"),
            "callees_diffs": sum(1 for f in r["fields"] if f["class"] == "callees"),
            "other_diffs": sum(1 for f in r["fields"] if f["class"] == "other"),
        })
    comp = {
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "rustc": "1.95.0 (59807616e 2026-04-14)",
        "bodies_sha256": hashlib.sha256(blob).hexdigest(),
        "total_windows": len(comp_windows),
        "total_bytes": len(blob),
        "equal_non_cell": sum(w["equal_non_cell"] for w in comp_windows),
        "total_non_cell": sum(w["total_non_cell"] for w in comp_windows),
        "cell_fields": sum(w["cell_fields"] for w in comp_windows),
        "windows_at_100_pct": sum(1 for w in comp_windows if w["equal_non_cell"] == w["total_non_cell"]),
        "position_diffs": sum(w["position_diffs"] for w in comp_windows),
        "callees_diffs": sum(w["callees_diffs"] for w in comp_windows),
        "other_diffs": sum(w["other_diffs"] for w in comp_windows),
        "windows": comp_windows,
    }
    return ordered_recs, bytes(blob), comp


def check_committed(target):
    rc_verify = load_ref_check_verify()
    recs = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    blob = BODIES_PATH.read_bytes()

    require(comp["target"]["sha256"] == TARGET_SHA256, "target sha256 mismatch")
    require(hashlib.sha256(blob).hexdigest() == comp["bodies_sha256"], "bodies.bin sha256 mismatch")
    require(len(recs) == len(ALL_WINDOWS), f"expected {len(ALL_WINDOWS)} records, got {len(recs)}")

    # Verify each record against #115 with reference-check/verify.py check() AND byte_progress.compare
    node_bytes_all = (ROOT / TARGET_REL).read_bytes()
    for r, w in zip(recs, comp["windows"]):
        require(r["start"] == w["start"], "order mismatch")
        rc_verify.check(target, r)
        eq, nc, cells = score_record(r)
        exp = EXPECTED_SCORES[r["start"]]
        require((eq, nc, cells) == exp, f"{r['start']}: score {(eq, nc, cells)} != expected {exp}")
        body = blob[w["source_offset"]:w["source_offset"] + w["source_length"]]
        require(hashlib.sha256(body).hexdigest() == w["body_sha256"], f"{r['start']}: body_sha256 mismatch")
        va = int(r["start"], 16)
        target_body = target.elf.body(va, r["bytes"])
        relocs = [
            {"offset": f["offset"], "width": 4, "kind": f["kind"], "addend": f["delta"] - 4}
            for f in r["fields"]
        ]
        cmp_res = byte_progress.compare(target_body, body, relocs)
        require(cmp_res["relocation_qualified"], f"{r['start']}: not relocation_qualified")
        require(cmp_res["non_relocation_difference_offsets"] == [], f"{r['start']}: non-reloc diffs")
        print(f"OK {r['start']} ({r['bytes']:4d} B): {eq}/{nc} non-cell (+{cells} cell) [{r['harness']}]")

    require(comp["equal_non_cell"] == 198 and comp["total_non_cell"] == 199, "summary score mismatch")
    require(comp["windows_at_100_pct"] == 6, "expected 6/7 windows at 100%")
    require(comp["position_diffs"] == 0 and comp["callees_diffs"] == 0, "expected 0 position/callees diffs")
    print(
        f"CHECK PASS: {comp['total_windows']} windows, {comp['total_bytes']} B, "
        f"{comp['equal_non_cell']}/{comp['total_non_cell']} non-cell equal (+{comp['cell_fields']} cell), "
        f"{comp['windows_at_100_pct']}/{comp['total_windows']} at 100.00%, "
        f"bodies.bin sha256={comp['bodies_sha256']}"
    )
    return recs, blob, comp


def run_mutation_controls(target, recs, blob, comp):
    rc_verify = load_ref_check_verify()

    def must_fail(name, fn):
        try:
            fn()
        except (SystemExit, ValueError) as e:
            print(f"NEGATIVE {name} rejected: {str(e)[:100]}")
            return
        raise SystemExit(f"FAIL: negative control {name!r} was not rejected!")

    # 1. 1-bit flip in unlinked body outside relocations
    w0 = comp["windows"][0]
    r0 = recs[0]
    b0 = bytearray(blob[w0["source_offset"]:w0["source_offset"] + w0["source_length"]])
    rel_set = {f["offset"] + k for f in r0["fields"] for k in range(4)}
    flip_idx = next(i for i in range(len(b0)) if i not in rel_set)
    b0[flip_idx] ^= 0x01
    t0 = target.elf.body(int(r0["start"], 16), r0["bytes"])
    relocs0 = [{"offset": f["offset"], "width": 4, "kind": f["kind"], "addend": f["delta"] - 4} for f in r0["fields"]]
    cmp_bad = byte_progress.compare(t0, bytes(b0), relocs0)
    require(not cmp_bad["relocation_qualified"] and flip_idx in cmp_bad["non_relocation_difference_offsets"],
            "1-bit body flip not rejected")
    print(f"NEGATIVE 1-bit body flip at +{flip_idx:#x} rejected: non_reloc_diffs={cmp_bad['non_relocation_difference_offsets']}")

    # 2. Mutated destination VA on a code call
    r_dest = copy.deepcopy(recs[0])
    f_code = next(f for f in r_dest["fields"] if f["class"] == "code")
    f_code["to"] = hex(int(f_code["to"], 16) + 16)
    must_fail("mutated call destination", lambda: rc_verify.check(target, r_dest))

    # 3. Swapped class (other -> code on 0x4524660+0x223)
    r_evm = copy.deepcopy(next(r for r in recs if r["start"] == "0x4524660"))
    f_other = next(f for f in r_evm["fields"] if f["class"] == "other")
    f_other["class"] = "code"
    must_fail("swapped class other->code", lambda: rc_verify.check(target, r_evm))

    # 4. Mutated panic location line on 0x4524660 (db/src/owned_db_home.rs:72:37 -> line 73)
    r_loc = copy.deepcopy(next(r for r in recs if r["start"] == "0x4524660"))
    f_loc = next(f for f in r_loc["fields"] if f["class"] == "location" and "owned_db_home.rs" in f["compiled"]["location"][0])
    f_loc["compiled"]["location"][1] = 73
    must_fail("mutated location line", lambda: rc_verify.check(target, r_loc))


def rebuild_all(target, lib, run_controls=False):
    with tempfile.TemporaryDirectory(prefix="hl115_wave2_") as td:
        tdp = Path(td)
        t_dir = tdp / "target_table"
        e_dir = tdp / "target_evm"
        t_recs, t_bodies = build_table_entry(tdp, target, lib, shared_target=t_dir, tag="pos")
        e_recs, e_bodies = build_evm_open(tdp, target, lib, shared_target=e_dir, tag="pos")
        recs_by = {r["start"]: r for r in t_recs + e_recs}
        bodies_by = {**t_bodies, **e_bodies}
        assembled = assemble_artifacts(recs_by, bodies_by)
        if run_controls:
            run_compiled_source_controls(tdp, target, lib, t_dir, e_dir)
        return assembled


def run_compiled_source_controls(tdp, target, lib, t_dir, e_dir):
    # 1. ctl_threshold: SLOW=5001 breaks 0x3704880, 0x3704e80, 0x3704210 (reuses compiled jemalloc/rocksdb)
    r_thr, _ = build_table_entry(tdp, target, lib, extra_cfg="ctl_threshold", shared_target=t_dir, tag="thr")
    s_thr = {r["start"] for r in r_thr}
    for va in ("0x3704880", "0x3704e80", "0x3704210"):
        require(va not in s_thr, f"ctl_threshold unexpectedly matched {va}")
    print(f"NEGATIVE compiled ctl_threshold rejected: matched={sorted(s_thr)} (none of 3 entry windows)")

    # 2. ctl_cgu4: baseline cgu=4 breaks 0x3d9e820 and drops entry windows to 41/42
    r_c4, _ = build_table_entry(tdp, target, lib, cgu_override=4, shared_target=t_dir, tag="cgu4")
    by_c4 = {r["start"]: r for r in r_c4}
    require("0x3d9e820" not in by_c4, "ctl_cgu4 unexpectedly matched 0x3d9e820")
    eq_880, nc_880, _ = score_record(by_c4["0x3704880"])
    require(eq_880 == 41 and nc_880 == 42, f"ctl_cgu4 expected 41/42 on 0x3704880, got {eq_880}/{nc_880}")
    print(f"NEGATIVE compiled ctl_cgu4 rejected: 0x3d9e820 absent, 0x3704880 degraded to {eq_880}/{nc_880}")

    # 3. ctl_bad_line: shifts self.dirs[&shard] to line 74 col 30 -> 0x4524660+0x399 degrades location->position
    # Pass --cfg ctl_bad_line only to db via CARGO_ENCODED_RUSTFLAGS? Or clean build in e_dir_bad (fast, ~15s)
    r_ln, _ = build_evm_open(tdp, target, lib, extra_cfg="ctl_bad_line", shared_target=tdp / "target_evm_bad", tag="bad_line")
    by_ln = {r["start"]: r for r in r_ln}
    require("0x4524660" in by_ln, "ctl_bad_line should still match 0x4524660 bytes")
    f_399 = next(f for f in by_ln["0x4524660"]["fields"] if f["offset"] == 0x399)
    require(f_399["class"] == "position", f"ctl_bad_line expected position at +0x399, got {f_399['class']}")
    print(f"NEGATIVE compiled ctl_bad_line rejected: 0x4524660+0x399 degraded to {f_399['class']} ({f_399['compiled']['location']})")


def write_manifest():
    entries = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file() or p.name == "MANIFEST.sha256" or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(HERE).as_posix()
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        entries.append(f"{h}  {rel}")
    MANIFEST_PATH.write_text("\n".join(entries) + "\n", encoding="utf-8")
    print(f"Wrote MANIFEST.sha256 ({len(entries)} files)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="Read-only check of committed records & bodies (default)")
    ap.add_argument("--self-test", action="store_true", help="Read-only check + 4 mutation controls")
    ap.add_argument("--rebuild", action="store_true", help="Read-only full offline rebuild, unit tests, and negative controls")
    ap.add_argument("--double-build", action="store_true", help="With --rebuild, run two independent clean builds")
    ap.add_argument("--write", action="store_true", help="Rebuild and overwrite committed outputs")
    args = ap.parse_args()

    target = refs.Target()

    if args.write:
        lib = placer.library()
        recs, blob, comp = rebuild_all(target, lib, run_controls=True)
        BODIES_PATH.write_bytes(blob)
        RECORDS_PATH.write_text(json.dumps(recs, indent=2) + "\n", encoding="utf-8")
        COMPARISON_PATH.write_text(json.dumps(comp, indent=2) + "\n", encoding="utf-8")
        check_committed(target)
        run_mutation_controls(target, recs, blob, comp)
        with tempfile.TemporaryDirectory(prefix="hl115_wave2_tests_") as td:
            run_rust_unit_tests(Path(td))
        write_manifest()
        return

    recs, blob, comp = check_committed(target)

    if args.self_test or args.rebuild:
        run_mutation_controls(target, recs, blob, comp)

    if args.rebuild:
        lib = placer.library()
        with tempfile.TemporaryDirectory(prefix="hl115_wave2_tests_") as td:
            run_rust_unit_tests(Path(td))
        rebuilt_recs, rebuilt_blob, rebuilt_comp = rebuild_all(target, lib, run_controls=True)
        require(rebuilt_blob == blob, "rebuilt bodies.bin differs from committed bodies.bin")
        require(rebuilt_comp["bodies_sha256"] == comp["bodies_sha256"], "rebuilt bodies_sha256 mismatch")
        require(rebuilt_recs == recs, "rebuilt records.json differs from committed records.json")
        print(f"REBUILD PASS (read-only): bit-identical bodies.bin sha256={rebuilt_comp['bodies_sha256']}")

        if args.double_build or os.environ.get("HL_DOUBLE_BUILD") == "1":
            recs2, blob2, comp2 = rebuild_all(target, lib, run_controls=False)
            require(blob2 == blob and recs2 == recs, "double-build mismatch")
            print(f"DOUBLE-BUILD PASS: bit-identical bodies.bin sha256={comp2['bodies_sha256']}")


if __name__ == "__main__":
    main()
