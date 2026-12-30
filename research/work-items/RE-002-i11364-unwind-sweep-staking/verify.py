#!/usr/bin/env python3
"""Staking unwind sweep: close all 21 remaining size-matched no-verdict staking
unwind windows (15 open.equal + 6 open.padding) plus upgrade 2 padding windows
(0x3bcb9a0, 0x3bcc440) to equal -> 778/779 (99.87%) #115 staking unwind coverage
(only unequal-size diagnostic window 0x1f9ad20 remains open) (#3928, #11364).

  verify.py                    recheck results.tsv against #115 without a compiler, plus negative controls
  verify.py --sweep --report   rebuild all owning packets (offline rustc 1.95.0) and rewrite results
"""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIRST = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-transport"
spec = importlib.util.spec_from_file_location("unwind_sweep_transport_first_st", FIRST / "verify.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
sweep.HERE = HERE
base, compare, unwind = sweep.base, sweep.compare, sweep.unwind

COMPONENTS = ("staking",)


def target_starts():
    return {
        w["start"]
        for w in sweep.byte_progress.load_registry(ROOT)["windows"]
        if w.get("target", "node115") == "node115" and w.get("component") in COMPONENTS
    }


sweep.transport_starts = target_starts
check = sweep.check
controls = sweep.controls
WORK = Path(os.environ.get("UNWIND_SWEEP_WORK", ROOT / "work/unwind-sweep-staking"))
base.WORK = WORK

TRIPLE = "x86_64-unknown-linux-gnu"
JOBS = os.environ.get("CARGO_BUILD_JOBS", "8")

BASE_FLAGS = [
    "rustc", "+1.95.0", "--edition=2024", "--crate-name=p", "-Copt-level=3",
    "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Crelocation-model=pic",
    "-Cllvm-args=-import-instr-limit=50", "probe.rs",
]
THIN_FLAGS = [
    "--crate-type=cdylib", "-Clto=thin", "-Csave-temps", "-Clinker=true",
    "-Cllvm-args=-threads=2", "-o", "lib.so",
]
RLIB_FLAGS = ["--crate-type=rlib", "-Csave-temps"]


def committed_prior(target):
    """Best verdict per window over every committed ledger except this packet (idempotent)."""
    sys.path.insert(0, str(ROOT / "tools"))
    import unwind_registry as ur

    mine = str((HERE / "results.tsv").relative_to(ROOT))
    return {
        va: rec["result"]
        for va, rec in ur.import_ledgers(target, ROOT, exclude=(mine,)).items()
    }


def _tail(r):
    lines = (r.stderr or r.stdout or "").strip().splitlines()
    return lines[-1][:180] if lines else ""


def _ingest(ledger, label, objs, note, elapsed):
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        res = ledger.add_objects(label, objs, note, elapsed)
    finally:
        compare.SAME = same
    print(f"[staking] {label}: {len(objs)} objects -> {json.dumps(res)} ({note})", flush=True)
    return res


def run_build_sh_harnesses(ledger, keep=False):
    # 1. RE-008-staking-buffered-profile (0x1e28ea0, 0x1e32230, 0x2012290, 0x20ac350, 0x39cf110, 0x3a5c4e0, 0x56d4d90)
    rel = "research/work-items/RE-008-staking-buffered-profile"
    tag = "unwind-st-bufprof"
    out = ROOT / "work/json5" / tag
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    r = subprocess.run(["bash", str(ROOT / rel / "build.sh"), tag], cwd=ROOT, capture_output=True, text=True)
    note = "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 2. RE-008-staking-epoch-json (0x1ea22a0)
    rel = "research/work-items/RE-008-staking-epoch-json"
    tag = "unwind-st-epoch"
    out = ROOT / "work/json5" / tag
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    r = subprocess.run(["bash", str(ROOT / rel / "build.sh"), tag], cwd=ROOT, capture_output=True, text=True)
    note = "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 4. RE-008-node115-json-second-band (0x40daed0)
    rel = "research/work-items/RE-008-node115-json-second-band"
    out = WORK / "json-second-band"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    r = subprocess.run(["bash", str(ROOT / rel / "rebuild.sh"), str(out)], cwd=ROOT, capture_output=True, text=True)
    note = "rebuild.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 5. RE-002-node115-serde-exchange-staking-drop (0x302a740, 0x3d0df30, 0x3f3d430)
    rel = "research/work-items/RE-002-node115-serde-exchange-staking-drop"
    out = WORK / "serde-exchange-staking-drop"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    r = subprocess.run(["bash", str(ROOT / rel / "build.sh"), str(out)], cwd=ROOT, capture_output=True, text=True)
    note = "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 6. RE-008-staking-tracker-result-drop-3009d40 (0x3009d40)
    rel = "research/work-items/RE-008-staking-tracker-result-drop-3009d40"
    h_dir = ROOT / "research/work-items/RE-008-alt-state-type-decoders"
    stage = ROOT / "work/unwind-st-tracker-deps"
    shutil.rmtree(stage, ignore_errors=True)
    began = time.time()
    objs = []
    try:
        r0 = subprocess.run(
            ["bash", str(h_dir / "build.sh"), "state", "work/unwind-st-tracker-deps", "--features", "full,vote-rows,io-drop-ref"],
            cwd=ROOT, capture_output=True, text=True,
        )
        if r0.returncode != 0:
            note = f"deps exit {r0.returncode}: {_tail(r0)}"
        else:
            pdir = WORK / "tracker-result-drop-probe"
            shutil.rmtree(pdir, ignore_errors=True)
            pdir.mkdir(parents=True)
            alloc = (ROOT / "research/work-items/RE-008-staking-pending-step-3d6b810/allocator.rs").read_text(encoding="utf-8")
            probe = (ROOT / rel / "probe.rs").read_text(encoding="utf-8")
            (pdir / "probe.rs").write_text(alloc + probe, encoding="utf-8")
            deps = stage / f"{TRIPLE}/release/deps"
            flags = list(BASE_FLAGS)
            flags[6] = "-Ccodegen-units=2"
            flags.extend(["-L", f"dependency={stage / 'release/deps'}", "-L", f"dependency={deps}"])
            for crate in ("alt_state_decode", "rmp_serde"):
                archive, = deps.glob(f"lib{crate}-*.rlib")
                flags.extend(["--extern", f"{crate}={archive}"])
            flags.extend(["--cfg", "by_ref", "-Csymbol-mangling-version=v0", "-Cllvm-args=-inline-threshold=200", "-Awarnings"])
            flags.extend(THIN_FLAGS)
            r1 = subprocess.run(flags, cwd=pdir, capture_output=True, text=True)
            note = "rustc tracker probe ok" if r1.returncode == 0 else f"probe exit {r1.returncode}: {_tail(r1)}"
            objs = list(compare.objects(pdir))
            if not keep:
                shutil.rmtree(pdir, ignore_errors=True)
    except Exception as exc:
        note = f"err: {exc}"
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(stage, ignore_errors=True)


def run_rustc_script_harnesses(ledger, keep=False):
    items = ROOT / "research/work-items"

    # 7. RE-008-staking-pending-step-3d6b810 + RE-008-staking-withdrawal-drop-3d904b0 (0x3d6b810, 0x3d904b0)
    rel = "research/work-items/RE-008-staking-pending-step-3d6b810"
    out = WORK / "pending-step"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    base_l1 = (ROOT / "src/node115-base/src/l1_map.rs").read_text(encoding="utf-8")
    src = (
        "#[allow(dead_code)] mod l1_map {\n" + base_l1 + "\n}\nuse l1_map::L1Map;\n"
        + (ROOT / rel / "allocator.rs").read_text(encoding="utf-8")
        + (ROOT / rel / "probe.rs").read_text(encoding="utf-8")
    )
    (out / "probe.rs").write_text(src, encoding="utf-8")
    flags = list(BASE_FLAGS)
    flags[8] = "-Cllvm-args=-import-instr-limit=100"
    r = subprocess.run([*flags, *THIN_FLAGS, "-Awarnings"], cwd=out, capture_output=True, text=True)
    note = "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out))
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 8. RE-008-staking-proposal-count-37bfea0 (0x37bfea0)
    rel = "research/work-items/RE-008-staking-proposal-count-37bfea0"
    out = WORK / "proposal-count"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    shutil.copyfile(ROOT / rel / "probe.rs", out / "probe.rs")
    flags = list(BASE_FLAGS)
    flags[6] = "-Ccodegen-units=7"
    flags[8] = "-Cllvm-args=-import-instr-limit=120 -inline-threshold=300"
    r = subprocess.run([*flags, *RLIB_FLAGS, "-Awarnings"], cwd=out, capture_output=True, text=True)
    note = "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out))
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 9. RE-008-staking-stake-dedup-3d9b3f0 (0x3d9b3f0)
    rel = "research/work-items/RE-008-staking-stake-dedup-3d9b3f0"
    out = WORK / "stake-dedup"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    shutil.copyfile(items / "RE-008-node115-staking-identity-batch-25/probe.rs", out / "probe.rs")
    r = subprocess.run([*BASE_FLAGS, *RLIB_FLAGS, "-Awarnings"], cwd=out, capture_output=True, text=True)
    note = "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out))
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 10. RE-008-staking-reward-rows-3dce3c0 (0x3dce3c0)
    # 11. RE-008-staking-retired-signers-3d6c410 (0x3d6c410)
    # 12. RE-008-staking-validator-union-451d300 (0x3dd08a0)
    two_crate_specs = [
        ("research/work-items/RE-008-staking-reward-rows-3dce3c0",
         items / "RE-008-staking-reward-rows-3dce3c0/bridge.rs",
         items / "RE-008-staking-reward-rows-3dce3c0/probe.rs",
         16, 100),
        ("research/work-items/RE-008-staking-retired-signers-3d6c410",
         items / "RE-008-staking-retired-signers-3d6c410/bridge.rs",
         items / "RE-008-staking-retired-signers-3d6c410/probe.rs",
         4, 50),
        ("research/work-items/RE-008-staking-validator-union-451d300",
         items / "RE-008-staking-profile-signers-3dc9ec0/bridge.rs",
         items / "RE-008-staking-validator-union-451d300/probe.rs",
         16, 50),
    ]
    for rel, up_p, down_p, cgu, limit in two_crate_specs:
        out = WORK / Path(rel).name
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began = time.time()
        shutil.copyfile(up_p, out / "bridge.rs")
        shutil.copyfile(down_p, out / "probe.rs")
        r0 = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
             "--crate-type=rlib", "bridge.rs", "-Awarnings"],
            cwd=out, capture_output=True, text=True,
        )
        if r0.returncode != 0:
            note = f"up exit {r0.returncode}: {_tail(r0)}"
            objs = []
        else:
            flags = list(BASE_FLAGS)
            flags[6] = f"-Ccodegen-units={cgu}"
            flags[8] = f"-Cllvm-args=-import-instr-limit={limit}"
            r1 = subprocess.run(
                [*flags, *THIN_FLAGS, "--extern", "bridge=libbridge.rlib", "-Awarnings"],
                cwd=out, capture_output=True, text=True,
            )
            note = "rustc 2-crate ok" if r1.returncode == 0 else f"down exit {r1.returncode}: {_tail(r1)}"
            objs = list(compare.objects(out))
        _ingest(ledger, rel, objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)

    # 13. RE-008-staking-tree-collect-3db7f00 (0x3db7f00)
    rel = "research/work-items/RE-008-staking-tree-collect-3db7f00"
    out = WORK / "tree-collect"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    tree_dir = items / "RE-008-node115-lifecycle-btreemap-from-vecdeque"
    extra = (ROOT / rel / "links.rs").read_text(encoding="utf-8")
    up_src = (
        (tree_dir / "bridge.rs").read_text(encoding="utf-8")
        + extra.replace("#[unsafe(no_mangle)]", "#[inline(never)]")
        + "\npub enum Link { A(K), B(K), C }\n"
    )
    down_src = (
        (tree_dir / "candidate.rs").read_text(encoding="utf-8")
        + extra
        + "\nuse bridge::Link;\n"
        + (ROOT / rel / "sort.rs").read_text(encoding="utf-8")
    )
    (out / "bridge.rs").write_text(up_src, encoding="utf-8")
    (out / "candidate.rs").write_text(down_src, encoding="utf-8")
    rust21 = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
    r0 = subprocess.run([*rust21, "--crate-type=rlib", "bridge.rs", "-Awarnings"], cwd=out, capture_output=True, text=True)
    if r0.returncode != 0:
        note = f"up exit {r0.returncode}: {_tail(r0)}"
        objs = []
    else:
        r1 = subprocess.run(
            [*rust21, "--crate-type=cdylib", "-Csave-temps", "-Cllvm-args=-threads=2",
             "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
             "candidate.rs", "-Clinker=true", "-o", "lib.so", "-Clto=thin",
             "-Ccodegen-units=8", "-Awarnings"],
            cwd=out, capture_output=True, text=True,
        )
        note = "rustc tree-collect ok" if r1.returncode == 0 else f"down exit {r1.returncode}: {_tail(r1)}"
        objs = list(compare.objects(out))
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sweep", action="store_true")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    target = unwind.load_target()
    if args.sweep or args.report:
        starts = target_starts()
        prior = committed_prior(target)
        owners = sweep.upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        if args.sweep:
            run_build_sh_harnesses(ledger, args.keep)
            run_rustc_script_harnesses(ledger, args.keep)
        if args.report:
            out = sweep.report(ledger, target, prior, owners, starts)
            print("REPORT:", json.dumps(out["totals"], indent=1), flush=True)
        return
    rows, dropped, totals = sweep.check(target)
    print(f"{rows} windows rechecked against #115 ({dropped} no longer registered staking)")
    print(json.dumps(totals, indent=1))
    ctrl = sweep.controls(target)
    for name, outcome in ctrl:
        print(f"control: {name}: {outcome}")
    unwind.require(all(o == "rejected" for _, o in ctrl), "a negative control was accepted")


if __name__ == "__main__":
    main()
