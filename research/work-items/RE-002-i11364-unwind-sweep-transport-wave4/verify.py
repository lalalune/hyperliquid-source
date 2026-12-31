#!/usr/bin/env python3
"""Transport unwind sweep, wave 4: 8 owning first-party transport packets
(RE-006 dec24 forward-loop, async-greeting cgu=1, lz4-timing -> rw-observers + sampler-placement,
a-pool, a-delay, channel-error, and placed-decoder) (#3911, #11364).

  verify.py                    recheck results.tsv against #115 without a compiler, plus negative controls
  verify.py --sweep --report   rebuild all 8 packets (offline rustc 1.95.0) and rewrite results
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIRST = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-transport"
spec = importlib.util.spec_from_file_location("unwind_sweep_transport_first", FIRST / "verify.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
sweep.HERE = HERE
base, compare, unwind = sweep.base, sweep.compare, sweep.unwind
check = sweep.check
controls = sweep.controls
WORK = Path(os.environ.get("UNWIND_SWEEP_WORK", ROOT / "work/unwind-sweep-transport-wave4"))
base.WORK = WORK

TRIPLE = "x86_64-unknown-linux-gnu"
JOBS = os.environ.get("CARGO_BUILD_JOBS", "8")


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
    lines = r.stderr.strip().splitlines()
    return lines[-1][:180] if lines else ""


def _ingest(ledger, label, objs, note, elapsed):
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        res = ledger.add_objects(label, objs, note, elapsed)
    finally:
        compare.SAME = same
    print(f"[wave4] {label}: {len(objs)} objects -> {json.dumps(res, sort_keys=True)} ({note})", flush=True)
    return res


def run_forward_loop(ledger, keep=False):
    rel = "research/work-items/RE-006-i3911-transport-dec24-forward-loop"
    pkt = ROOT / rel
    out = WORK / "forward-loop"
    shutil.rmtree(out, ignore_errors=True)
    src = out / "source"
    shutil.copytree(pkt / "source", src)
    for path in src.rglob("Cargo.toml"):
        text = re.sub(r'"(?:\.\./){4}', f'"{ROOT}/', path.read_text(encoding="utf-8"))
        text = re.sub(r'"(?:\.\./){3}RE-', f'"{pkt.parent}/RE-', text)
        path.write_text(text, encoding="utf-8")
    home, tdir = out / "cargo-home", out / "target"
    home.mkdir(parents=True)
    began = time.time()
    env = dict(
        os.environ,
        CARGO_HOME=str(home),
        CARGO_TARGET_DIR=str(tdir),
        RUSTFLAGS="-Csave-temps -Clinker=true -Awarnings",
        CARGO_BUILD_JOBS="3",
    )
    r = subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
        cwd=src, env=env, capture_output=True, text=True,
    )
    note = "cargo dec24 ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(tdir)) if tdir.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def run_async_greeting(ledger, keep=False):
    rel = "research/work-items/RE-012-node115-async-greeting"
    d = ROOT / rel
    out = WORK / "async-greeting-cgu1"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(out),
        CARGO_INCREMENTAL="0",
        RUSTFLAGS="-Csave-temps -Awarnings",
        CARGO_BUILD_JOBS=JOBS,
    )
    r = subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--manifest-path", str(d / "Cargo.toml"),
         "--release", "--offline", "--locked", "--", "-Csave-temps", "-Ccodegen-units=1"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    note = "cargo rustc cgu1 ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, f"{rel}#cgu1", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def run_lz4_observers_and_sampler(ledger, keep=False):
    out = WORK / "lz4-pipeline"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    s = ROOT / "research/work-items/RE-012-node115-lz4-timing"
    p = ROOT / "research/work-items/RE-012-node115-rw-observers"
    sp_dir = s / "sampler-placement"
    tdir = out / "dep"
    msg = out / "messages.json"
    began = time.time()
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(tdir),
        CARGO_INCREMENTAL="0",
        CARGO_BUILD_JOBS=JOBS,
        RUSTFLAGS="-Csave-temps -Awarnings",
    )
    r = subprocess.run(
        ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
         "--manifest-path", str(s / "Cargo.toml"), "--message-format=json"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    if r.returncode != 0:
        _ingest(ledger, "research/work-items/RE-012-node115-lz4-timing", [], f"exit {r.returncode}: {_tail(r)}", time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)
        return
    msg.write_text(r.stdout, encoding="utf-8")
    _ingest(ledger, "research/work-items/RE-012-node115-lz4-timing", list(compare.objects(tdir)), "cargo ok", time.time() - began)

    # rw-observers
    began = time.time()
    rw_dir = out / "rw-obs"
    r2 = subprocess.run([sys.executable, "-B", str(p / "build.py"), str(msg), str(rw_dir)],
                        cwd=ROOT, capture_output=True, text=True)
    objs2 = list(compare.objects(rw_dir)) if rw_dir.exists() else []
    _ingest(ledger, "research/work-items/RE-012-node115-rw-observers", objs2,
            "build.py ok" if r2.returncode == 0 else f"exit {r2.returncode}: {_tail(r2)}", time.time() - began)

    # sampler-placement (0x47855c0)
    began = time.time()
    deps = tdir / "release/deps"
    s_out = out / "sampler"
    s_out.mkdir(parents=True)
    sample_o = s_out / "sample.o"
    cmd = [
        "rustc", "+1.95.0", "--edition=2024", "-O", "--crate-type=lib", "--emit=obj",
        "-Cllvm-args=-disable-nounwind-inference", "-L", f"dependency={deps}",
    ]
    for crate in ("parking_lot", "tikv_jemallocator"):
        libs = sorted(deps.glob(f"lib{crate}-*.rlib"))
        if libs:
            cmd.extend(["--extern", f"{crate}={libs[0]}"])
    r3 = subprocess.run(cmd + [str(sp_dir / "sample.rs"), "-o", str(sample_o)],
                        cwd=ROOT, capture_output=True, text=True)
    objs3 = list(compare.objects(s_out)) if (r3.returncode == 0 and sample_o.is_file()) else []
    _ingest(ledger, "research/work-items/RE-012-node115-lz4-timing/sampler-placement", objs3,
            "rustc sample.o ok" if r3.returncode == 0 else f"exit {r3.returncode}: {_tail(r3)}", time.time() - began)

    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def run_script_packets(ledger, keep=False):
    # a-pool
    rel = "research/work-items/RE-012-i3911-a-pool"
    out = WORK / "a-pool"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    r = subprocess.run([sys.executable, "-B", str(ROOT / rel / "rebuild.py"), str(out)],
                       cwd=ROOT, capture_output=True, text=True)
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, "rebuild.py ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # a-delay
    rel = "research/work-items/RE-012-i3911-a-delay"
    out = WORK / "a-delay"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    r = subprocess.run([sys.executable, "-B", str(ROOT / rel / "build.py"), str(out)],
                       cwd=ROOT, capture_output=True, text=True)
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, "build.py ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # channel-error
    rel = "research/work-items/RE-012-i3911-channel-error"
    out = WORK / "channel-error"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    sp = importlib.util.spec_from_file_location("chan_err_chk", ROOT / rel / "check.py")
    mod = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(mod)
    try:
        mod.build(out, typo=False)
        note = "check.build ok"
    except Exception as exc:
        note = f"err: {exc}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # placed-decoder (0x2ce1590)
    rel = "research/work-items/RE-012-node115-transport-greeting-decode/placed-decoder"
    parent = ROOT / "research/work-items/RE-012-node115-transport-greeting-decode"
    out = WORK / "placed-decoder"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    r0 = subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--no-run",
         "--manifest-path", str(parent / "Cargo.toml"), "--quiet"],
        cwd=ROOT, env=dict(os.environ, CARGO_TARGET_DIR=str(out)), capture_output=True, text=True,
    )
    objs = []
    if r0.returncode != 0:
        note = f"cargo test exit {r0.returncode}: {_tail(r0)}"
    else:
        sp = importlib.util.spec_from_file_location("placed_dec_replay", ROOT / rel / "replay.py")
        pmod = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(pmod)
        try:
            pmod.build(out, True, True)
            note = "replay.build ok"
            dec_o = out / "decoder.o"
            if dec_o.is_file():
                objs = list(compare.objects(out))
        except Exception as exc:
            note = f"build err: {exc}"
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
        transport = sweep.transport_starts()
        prior = committed_prior(target)
        owners = sweep.upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        if args.sweep:
            run_forward_loop(ledger, args.keep)
            run_async_greeting(ledger, args.keep)
            run_lz4_observers_and_sampler(ledger, args.keep)
            run_script_packets(ledger, args.keep)
        if args.report:
            out = sweep.report(ledger, target, prior, owners, transport)
            print("REPORT:", json.dumps(out["totals"], indent=1, sort_keys=True), flush=True)
        return
    rows, dropped, totals = sweep.check(target)
    print(f"{rows} windows rechecked against #115 ({dropped} no longer registered transport)")
    print(json.dumps(totals, indent=1, sort_keys=True))
    ctrl = sweep.controls(target)
    for name, outcome in ctrl:
        print(f"control: {name}: {outcome}")
    unwind.require(all(o == "rejected" for _, o in ctrl), "a negative control was accepted")


if __name__ == "__main__":
    main()
