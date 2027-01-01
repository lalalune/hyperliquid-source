#!/usr/bin/env python3
"""RE-009 #3910 Wave 3: close snapshot-drops (0x2480b30, 0x24832e0 -> 100%),
route-release (0x2ddea30 -> 100%, +0x2c 0x1697b60 across 5 windows, 0x1697b60 -> 100%),
and 3 shared direct storage callees (0x26e2a80, 0x231e050, 0x43034f0 -> 100%).

Targets Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
parsed strictly as data and never executed.

Usage:
  verify.py                 --check (read-only verification of committed records.json & bodies.bin)
  verify.py --self-test     --check plus 4 record/byte corruption controls (read-only)
  verify.py --rebuild       --self-test plus clean offline rustc 1.95.0 rebuilds, 6 Rust unit tests,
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
JEM_SHIM_RS = HERE.parent / "RE-009-i3910-storage-snapshot-drops-wave2/jem_shim.rs"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REF_CHECK))
import refs  # noqa: E402
import placer  # noqa: E402

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

SNAP_WINDOWS = [0x2480b30, 0x24832e0, 0x2428410, 0x2428930, 0x230af10]
ROUTE_WINDOWS = [0x2ddea30, 0x51b2d90, 0x5b0a510, 0x5b0d4b0, 0x5b27940]
ROUTE_DB_WINDOWS = [0x1697b60]
CALLEE_WINDOWS = [0x26e2a80, 0x231e050, 0x43034f0]
ALL_WINDOWS = SNAP_WINDOWS + ROUTE_WINDOWS + ROUTE_DB_WINDOWS + CALLEE_WINDOWS

EXPECTED_SCORES = {
    "0x2480b30": (7, 7, 0),
    "0x24832e0": (7, 7, 0),
    "0x2428410": (26, 26, 0),
    "0x2428930": (26, 26, 0),
    "0x230af10": (11, 11, 0),
    "0x2ddea30": (8, 8, 0),
    "0x51b2d90": (6, 8, 0),
    "0x5b0a510": (4, 8, 0),
    "0x5b0d4b0": (6, 8, 0),
    "0x5b27940": (6, 8, 0),
    "0x1697b60": (20, 20, 0),
    "0x26e2a80": (15, 15, 0),
    "0x231e050": (3, 3, 0),
    "0x43034f0": (3, 3, 0),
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


def base_cargo_env(cargo_home, target_dir, rustflags=""):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", str(Path.home())),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
        "CARGO_HOME": str(cargo_home),
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_INCREMENTAL": "0",
    }
    if rustflags:
        env["RUSTFLAGS"] = rustflags
    cc = select_c_compiler()
    if cc:
        env["CC"] = cc
    return env


def run_cmd(cmd, env=None, cwd=None):
    res = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(
            f"Command failed ({res.returncode}): {' '.join(map(str, cmd))}\n{res.stderr[-2000:]}"
        )
    return res


def score_record(rec):
    non_cell = [f for f in rec["fields"] if f["class"] != "cell"]
    eq = sum(1 for f in non_cell if f["class"] in refs.SAME)
    cells = sum(1 for f in rec["fields"] if f["class"] == "cell")
    return eq, len(non_cell), cells


def pick_best_records(recs):
    """When multiple symbols match the same window (e.g. 0x2480b30/0x24832e0 or route-tree), keep best."""
    best = {}
    for r in recs:
        st = r["start"]
        eq, nc, _ = score_record(r)
        if st not in best or (eq, -len(r["symbol"])) > (score_record(best[st])[0], -len(best[st]["symbol"])):
            best[st] = r
    return best


def extract_bodies_from_objs(obj_dir, recs_by_start):
    """Extract raw unlinked compiled function bytes matching each record's masked SHA-256."""
    wanted_by_key = {}
    for st, r in recs_by_start.items():
        wanted_by_key.setdefault((r["bytes"], r["sha256"]), []).append(st)
    found = {}
    for p in sorted(Path(obj_dir).glob("*.rcgu.o")):
        obj = placer.uc.Object(p.read_bytes())
        for name, kind, sec, value, size in obj.syms:
            if kind != 2 or sec == 0 or size == 0:
                continue
            if not any(sz == size for (sz, _) in wanted_by_key):
                continue
            body = obj.section(sec)[value:value + size]
            rel_offs = sorted(
                at - value
                for at, (rk, _, _) in obj.relocations(sec).items()
                if value <= at < value + size and rk in placer.KINDS
            )
            masked = refs.raw_equal.closure.masked(body, [(o, 4) for o in rel_offs])
            h = hashlib.sha256(masked).hexdigest()
            for st in wanted_by_key.get((size, h), []):
                if st not in found:
                    found[st] = body
    return found


def build_snapshot_drops(tmp_root, target, lib, extra_cfg=None, tag="pos"):
    cargo_home = tmp_root / f"home_snap_{tag}"
    out_dir = tmp_root / f"out_snap_{tag}"
    cargo_home.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    env = base_cargo_env(cargo_home, out_dir)
    rlib = out_dir / "libjem_shim.rlib"
    run_cmd([
        "rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib", "--crate-name=jem_shim",
        "-C", "opt-level=3", "-C", "overflow-checks=on", "-C", "embed-bitcode=yes",
        str(JEM_SHIM_RS), "-o", str(rlib),
    ], env=env)
    cmd = [
        "rustc", "+1.95.0", "--edition=2024", "--crate-type=bin", "--crate-name=drops",
        "-C", "opt-level=3", "-C", "lto=thin", "-C", "overflow-checks=on",
        "-C", "codegen-units=3", "-C", "save-temps",
        "--extern", f"jem_shim={rlib}",
        str(HERE / "harness/snapshot-drops/drops.rs"), "-o", str(out_dir / "drops"),
    ]
    if extra_cfg:
        cmd += ["--cfg", extra_cfg]
    run_cmd(cmd, env=env)
    recs = refs.windows(out_dir, target, set(SNAP_WINDOWS), lib)
    for r in recs:
        r["harness"] = "storage-reference-fixes-wave3:snapshot-drops"
    best = pick_best_records(recs)
    bodies = extract_bodies_from_objs(out_dir, best)
    return best, bodies


def build_route_release(tmp_root, target, lib, cgu, windows, extra_cfg=None, shared_target=None, tag="pos"):
    cargo_home = tmp_root / f"home_route_{tag}"
    target_dir = shared_target if shared_target is not None else (tmp_root / f"target_route_{tag}")
    obj_dir = tmp_root / f"objs_route_{tag}"
    cargo_home.mkdir(parents=True, exist_ok=True)
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True)
    deps_dir = target_dir / "release/deps"
    if deps_dir.exists():
        for old in sorted(deps_dir.glob("route_tree*.o")):
            old.unlink()
    env = base_cargo_env(cargo_home, target_dir)
    extra_args = ["-C", "save-temps", "-C", f"codegen-units={cgu}", "-C", "linker=true"]
    if extra_cfg:
        extra_args += ["--cfg", extra_cfg]
    cmd = [
        "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
        "--manifest-path", str(HERE / "harness/route-release/Cargo.toml"),
        "--config", f"profile.release.package.route-tree.codegen-units={cgu}",
        "--bin", "route-tree", "--", *extra_args,
    ]
    if extra_cfg == "ctl_fake_db":
        # ctl_fake_db lives in route_tree lib, so pass RUSTFLAGS for both lib and bin
        env["RUSTFLAGS"] = "--cfg ctl_fake_db"
        cmd = [
            "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
            "--manifest-path", str(HERE / "harness/route-release/Cargo.toml"),
            "--config", f"profile.release.package.route-tree.codegen-units={cgu}",
            "--bin", "route-tree", "--", "-C", "save-temps", "-C", "linker=true",
        ]
    run_cmd(cmd, env=env)
    objs = sorted(p for p in sorted(deps_dir.glob("route_tree*.rcgu.o")) if not p.name.endswith(".no-opt.rcgu.o"))
    require(objs, f"no route_tree .rcgu.o in {deps_dir}")
    for o in objs:
        (obj_dir / o.name).symlink_to(o)
    recs = refs.windows(obj_dir, target, set(windows), lib)
    suffix = "route-release" if cgu == 3 else "route-release-db"
    for r in recs:
        r["harness"] = f"storage-reference-fixes-wave3:{suffix}"
    best = pick_best_records(recs)
    bodies = extract_bodies_from_objs(obj_dir, best)
    return best, bodies


def build_shared_callees(tmp_root, target, lib, extra_cfg=None, shared_target=None, tag="pos"):
    cargo_home = tmp_root / f"home_callees_{tag}"
    target_dir = shared_target if shared_target is not None else (tmp_root / f"target_callees_{tag}")
    obj_dir = tmp_root / f"objs_callees_{tag}"
    cargo_home.mkdir(parents=True, exist_ok=True)
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True)
    deps_dir = target_dir / "release/deps"
    if deps_dir.exists():
        for old in sorted(deps_dir.glob("storage_shared_callees*.o")):
            old.unlink()
    env = base_cargo_env(cargo_home, target_dir)
    extra_args = ["-C", "save-temps", "-C", "codegen-units=2"]
    if extra_cfg:
        extra_args += ["--cfg", extra_cfg]
    cmd = [
        "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
        "--manifest-path", str(HERE / "harness/shared-callees/Cargo.toml"),
        "--bin", "storage_shared_callees", "--", *extra_args,
    ]
    run_cmd(cmd, env=env)
    objs = sorted(
        p for p in sorted(deps_dir.glob("storage_shared_callees*.rcgu.o"))
        if not p.name.endswith(".no-opt.rcgu.o")
    )
    require(objs, f"no storage_shared_callees .rcgu.o in {deps_dir}")
    for o in objs:
        (obj_dir / o.name).symlink_to(o)
    recs = refs.windows(obj_dir, target, set(CALLEE_WINDOWS), lib)
    for r in recs:
        r["harness"] = "storage-reference-fixes-wave3:shared-callees"
    best = pick_best_records(recs)
    bodies = extract_bodies_from_objs(obj_dir, best)
    return best, bodies


def run_rust_unit_tests(tmp_root):
    """Run real Rust unit tests across all 3 harnesses (2 + 3 + 1 = 6 tests) offline."""
    total = 0

    # 1. snapshot-drops (rustc --test)
    sd_dir = tmp_root / "test_snap"
    sd_dir.mkdir(parents=True, exist_ok=True)
    sd_home = tmp_root / "test_home_snap"
    sd_home.mkdir(parents=True, exist_ok=True)
    env_sd = base_cargo_env(sd_home, sd_dir)
    test_bin = sd_dir / "drops_test"
    run_cmd([
        "rustc", "+1.95.0", "--edition=2024", "--test",
        str(HERE / "harness/snapshot-drops/drops.rs"), "-o", str(test_bin),
    ], env=env_sd)
    res_sd = run_cmd([str(test_bin)], env=env_sd)
    m = re.search(r"test result: ok\. (\d+) passed; 0 failed", res_sd.stdout)
    require(m is not None, f"snapshot-drops unit tests failed:\n{res_sd.stdout}\n{res_sd.stderr}")
    n_sd = int(m.group(1))
    total += n_sd
    print(f"UNIT TEST snapshot-drops: {n_sd}/{n_sd} passed")

    # 2. shared-callees (cargo test --bin)
    ch_sc = tmp_root / "test_home_callees"
    td_sc = tmp_root / "test_target_callees"
    ch_sc.mkdir(parents=True, exist_ok=True)
    env_sc = base_cargo_env(ch_sc, td_sc)
    res_sc = run_cmd([
        "cargo", "+1.95.0", "test", "--bin", "storage_shared_callees", "--offline", "--locked",
        "--manifest-path", str(HERE / "harness/shared-callees/Cargo.toml"),
    ], env=env_sc)
    m = re.search(r"test result: ok\. (\d+) passed; 0 failed", res_sc.stdout)
    require(m is not None, f"shared-callees unit tests failed:\n{res_sc.stdout}\n{res_sc.stderr}")
    n_sc = int(m.group(1))
    total += n_sc
    print(f"UNIT TEST shared-callees: {n_sc}/{n_sc} passed")

    # 3. route-release (cargo test --lib with unresolved symbols ignored for rocks-sys FFI)
    ch_rr = tmp_root / "test_home_route"
    td_rr = tmp_root / "test_target_route"
    ch_rr.mkdir(parents=True, exist_ok=True)
    env_rr = base_cargo_env(ch_rr, td_rr, "-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    res_rr = run_cmd([
        "cargo", "+1.95.0", "test", "--lib", "--offline", "--locked",
        "--manifest-path", str(HERE / "harness/route-release/Cargo.toml"),
    ], env=env_rr)
    m = re.search(r"test result: ok\. (\d+) passed; 0 failed", res_rr.stdout)
    require(m is not None, f"route-release unit tests failed:\n{res_rr.stdout}\n{res_rr.stderr}")
    n_rr = int(m.group(1))
    total += n_rr
    print(f"UNIT TEST route-release: {n_rr}/{n_rr} passed")

    require(total == 6, f"expected 6 Rust unit tests, got {total}")
    return total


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
    recs = json.loads(RECORDS_PATH.read_text())
    comp = json.loads(COMPARISON_PATH.read_text())
    blob = BODIES_PATH.read_bytes()

    require(comp["target"]["sha256"] == TARGET_SHA256, "target sha256 mismatch")
    require(hashlib.sha256(blob).hexdigest() == comp["bodies_sha256"], "bodies.bin sha256 mismatch")
    require(len(recs) == len(ALL_WINDOWS), f"expected {len(ALL_WINDOWS)} records, got {len(recs)}")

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

    require(comp["equal_non_cell"] == 148 and comp["total_non_cell"] == 158, f"summary score mismatch: {comp['equal_non_cell']}/{comp['total_non_cell']}")
    require(comp["windows_at_100_pct"] == 10, f"expected 10/14 windows at 100%, got {comp['windows_at_100_pct']}")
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
    require(
        not cmp_bad["relocation_qualified"] and flip_idx in cmp_bad["non_relocation_difference_offsets"],
        "1-bit body flip was not rejected",
    )
    print(f"NEGATIVE bit_flip_body rejected at byte +{flip_idx:#x}")

    # 2. Corrupted call destination
    bad_dst = copy.deepcopy(r0)
    bad_dst["fields"][0]["to"] = hex(int(bad_dst["fields"][0]["to"], 16) + 0x10)
    must_fail("corrupt_destination", lambda: rc_verify.check(target, bad_dst))

    # 3. Swapped field class on an 'other' field in 0x51b2d90
    r_route = next(r for r in recs if r["start"] == "0x51b2d90")
    bad_cls = copy.deepcopy(r_route)
    other_idx = next(i for i, f in enumerate(bad_cls["fields"]) if f["class"] == "other")
    bad_cls["fields"][other_idx]["class"] = "code"
    must_fail("swapped_class_to_code", lambda: rc_verify.check(target, bad_cls))

    # 4. Corrupted masked sha256
    bad_sha = copy.deepcopy(r0)
    bad_sha["sha256"] = "0" * 64
    must_fail("corrupt_masked_sha256", lambda: rc_verify.check(target, bad_sha))
    print("SELF-TEST PASS: 4/4 mutation controls rejected")


def rebuild_all(target, lib, tmp_root, tag="run1", shared_route_target=None, shared_callee_target=None):
    recs_by_start = {}
    bodies_by_start = {}

    s_recs, s_bodies = build_snapshot_drops(tmp_root, target, lib, tag=tag)
    recs_by_start.update(s_recs)
    bodies_by_start.update(s_bodies)

    r_recs, r_bodies = build_route_release(
        tmp_root, target, lib, cgu=3, windows=ROUTE_WINDOWS,
        shared_target=shared_route_target, tag=f"{tag}_cgu3",
    )
    recs_by_start.update(r_recs)
    bodies_by_start.update(r_bodies)

    rdb_recs, rdb_bodies = build_route_release(
        tmp_root, target, lib, cgu=6, windows=ROUTE_DB_WINDOWS,
        extra_cfg="feature_keep_db_drop",
        shared_target=shared_route_target, tag=f"{tag}_cgu6",
    )
    recs_by_start.update(rdb_recs)
    bodies_by_start.update(rdb_bodies)

    c_recs, c_bodies = build_shared_callees(
        tmp_root, target, lib, shared_target=shared_callee_target, tag=tag,
    )
    recs_by_start.update(c_recs)
    bodies_by_start.update(c_bodies)

    return assemble_artifacts(recs_by_start, bodies_by_start)


def run_compiled_negative_controls(tmp_root, target, lib, shared_route_target, shared_callee_target):
    # Control 1: ctl_split_vec_drop adds Box::new(Vec<E>) -> 952B Swap drop splits to 187B, breaking 7/7 on 0x2480b30/0x24832e0
    bad_snap, _ = build_snapshot_drops(tmp_root, target, lib, extra_cfg="ctl_split_vec_drop", tag="ctl_split")
    s1 = score_record(bad_snap["0x2480b30"])[0] if "0x2480b30" in bad_snap else 0
    s2 = score_record(bad_snap["0x24832e0"])[0] if "0x24832e0" in bad_snap else 0
    require(s1 < 7 or s2 < 7, f"ctl_split_vec_drop unexpectedly kept 7/7 ({s1}, {s2})")
    print(f"COMPILED NEGATIVE ctl_split_vec_drop rejected: 0x2480b30={s1}/7 0x24832e0={s2}/7")

    # Control 2: ctl_fake_db replaces RocksDb with stand-in Db -> Arc::drop_slow shrinks 409B -> 201B, breaking 0x2ddea30 8/8
    bad_route, _ = build_route_release(
        tmp_root, target, lib, cgu=3, windows=[0x2ddea30], extra_cfg="ctl_fake_db",
        shared_target=tmp_root / "target_route_ctl_fake", tag="ctl_fake_db",
    )
    sr = score_record(bad_route["0x2ddea30"])[0] if "0x2ddea30" in bad_route else 0
    require(sr < 8, f"ctl_fake_db unexpectedly kept 8/8 ({sr})")
    print(f"COMPILED NEGATIVE ctl_fake_db rejected: 0x2ddea30={sr}/8")

    # Control 3: ctl_single_layout removes multi-layout Vec reserves -> do_reserve_and_handle specializes away from 142B 0x231e050
    bad_cal, _ = build_shared_callees(
        tmp_root, target, lib, extra_cfg="ctl_single_layout",
        shared_target=shared_callee_target, tag="ctl_single_layout",
    )
    require("0x231e050" not in bad_cal, "ctl_single_layout unexpectedly still matched 142B 0x231e050")
    print("COMPILED NEGATIVE ctl_single_layout rejected: 0x231e050 absent")


def write_manifest():
    entries = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE).as_posix()
        if rel in ("MANIFEST.sha256", "offline.log") or "__pycache__" in rel:
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        entries.append(f"{h}  {rel}")
    MANIFEST_PATH.write_text("\n".join(entries) + "\n")
    print(f"WROTE {MANIFEST_PATH.name} ({len(entries)} entries)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    target = refs.Target()
    actual_sha = hashlib.sha256((ROOT / TARGET_REL).read_bytes()).hexdigest()
    require(actual_sha == TARGET_SHA256, f"target binary SHA-256 mismatch: {actual_sha}")

    if args.write:
        lib = placer.library()
        with tempfile.TemporaryDirectory(prefix="hl115_storage_w3_") as td:
            tmp_root = Path(td)
            shared_r = tmp_root / "shared_route_target"
            shared_c = tmp_root / "shared_callee_target"
            recs, blob, comp = rebuild_all(
                target, lib, tmp_root, tag="write",
                shared_route_target=shared_r, shared_callee_target=shared_c,
            )
            RECORDS_PATH.write_text(
                "[\n" + ",\n".join(json.dumps(r, separators=(",", ":")) for r in recs) + "\n]\n"
            )
            BODIES_PATH.write_bytes(blob)
            COMPARISON_PATH.write_text(json.dumps(comp, indent=2) + "\n")
            run_rust_unit_tests(tmp_root)
            run_compiled_negative_controls(tmp_root, target, lib, shared_r, shared_c)
        check_committed(target)
        write_manifest()
        return

    recs, blob, comp = check_committed(target)
    if args.self_test or args.rebuild:
        run_mutation_controls(target, recs, blob, comp)
    if args.rebuild:
        lib = placer.library()
        with tempfile.TemporaryDirectory(prefix="hl115_storage_w3_rb_") as td:
            tmp_root = Path(td)
            shared_r = tmp_root / "shared_route_target"
            shared_c = tmp_root / "shared_callee_target"
            rb_recs, rb_blob, rb_comp = rebuild_all(
                target, lib, tmp_root, tag="rb1",
                shared_route_target=shared_r, shared_callee_target=shared_c,
            )
            require(rb_blob == blob, f"rebuilt bodies.bin differs: {rb_comp['bodies_sha256']} != {comp['bodies_sha256']}")
            require(
                [(r["start"], r["bytes"], r["sha256"], score_record(r)) for r in rb_recs]
                == [(r["start"], r["bytes"], r["sha256"], score_record(r)) for r in recs],
                "rebuilt records differ from committed records.json",
            )
            print(f"REBUILD PASS (trial 1): bit-identical bodies.bin sha256={rb_comp['bodies_sha256']}")

            if os.environ.get("HL_DOUBLE_BUILD") == "1":
                rb2_recs, rb2_blob, rb2_comp = rebuild_all(target, lib, tmp_root, tag="rb2")
                require(rb2_blob == rb_blob, "double-build non-determinism detected")
                print(f"DOUBLE-BUILD PASS (trial 2): bit-identical bodies.bin sha256={rb2_comp['bodies_sha256']}")

            run_rust_unit_tests(tmp_root)
            run_compiled_negative_controls(tmp_root, target, lib, shared_r, shared_c)
        print("ALL REBUILD CHECKS PASS (strictly read-only)")


if __name__ == "__main__":
    main()
