#!/usr/bin/env python3
"""Bridge & storage unwind sweep: close the remaining 28 no-verdict unwind windows
(27 bridge + 1 storage) so both bridge (499/499 = 100.0%, 0 open) and storage
(601/601 = 100.0%, all equal, 0 open) reach 100.0% #115 unwind coverage
(#3917, #3910, #11364).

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
spec = importlib.util.spec_from_file_location("unwind_sweep_transport_first_bs", FIRST / "verify.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
sweep.HERE = HERE
base, compare, unwind = sweep.base, sweep.compare, sweep.unwind

COMPONENTS = ("bridge", "storage")


def target_starts():
    return {
        w["start"]
        for w in sweep.byte_progress.load_registry(ROOT)["windows"]
        if w.get("target", "node115") == "node115" and w.get("component") in COMPONENTS
    }


sweep.transport_starts = target_starts
check = sweep.check
controls = sweep.controls
WORK = Path(os.environ.get("UNWIND_SWEEP_WORK", ROOT / "work/unwind-sweep-bridge-storage"))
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
    lines = (r.stderr or r.stdout or "").strip().splitlines()
    return lines[-1][:180] if lines else ""


def _ingest(ledger, label, objs, note, elapsed):
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        res = ledger.add_objects(label, objs, note, elapsed)
    finally:
        compare.SAME = same
    print(f"[bridge-storage] {label}: {len(objs)} objects -> {json.dumps(res, sort_keys=True)} ({note})", flush=True)
    return res


def _load_mod(name, path):
    sp = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(mod)
    return mod


def _remap_std():
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    info = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith("commit-hash:"))
    return f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{commit}"


def run_cargo_harnesses(ledger, keep=False):
    rustc_lib_crates = [
        ("research/work-items/RE-011-i3917-bridge-file-name-set",
         ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
        ("research/work-items/RE-011-i3917-bridge-ready-rounds",
         ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
        ("research/work-items/RE-011-i3917-bridge-ready-votes",
         ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
        ("research/work-items/RE-011-i3917-bridge-prune-epoch-votes",
         ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
        ("research/work-items/RE-011-i3917-bridge-open-vote-counts",
         ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
        ("research/work-items/RE-011-i3917-bridge-deposit-step",
         ["-Csave-temps", "-Crelocation-model=pie", "-Cllvm-args=-import-instr-limit=40", "--emit=obj"]),
        ("research/work-items/RE-011-i3917-bridge-deposit-finish",
         ["-Csave-temps", "-Crelocation-model=pie", "-Cllvm-args=-import-instr-limit=40", "--emit=obj"]),
        ("research/work-items/RE-011-i3917-bridge-validator-set-sign",
         ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
        ("research/work-items/RE-011-i3917-bridge-withdrawal-sign",
         ["-Csave-temps", "-Cllvm-args=-import-instr-limit=40", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]),
    ]
    for rel, flags in rustc_lib_crates:
        pkt = ROOT / rel
        out = WORK / pkt.name
        shutil.rmtree(out, ignore_errors=True)
        home = out / "cargo-home"
        home.mkdir(parents=True)
        began = time.time()
        cmd = [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--lib", "--target-dir", str(out / "target"), "--", *flags, "-Awarnings",
        ]
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS=JOBS)
        r = subprocess.run(cmd, cwd=pkt, env=env, capture_output=True, text=True)
        note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(out / "target")) if (out / "target").exists() else []
        _ingest(ledger, rel, objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)

    # RE-010-i3912-dash-triple-try-from (0x3b2c7e0)
    rel = "research/work-items/RE-010-i3912-dash-triple-try-from"
    pkt = ROOT / rel
    out = WORK / pkt.name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--target", TRIPLE, "--manifest-path", str(pkt / "Cargo.toml"),
    ]
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-C save-temps -Awarnings", CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    note = "cargo ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # RE-011-node115-bridge-identity-batch-24 (--profile cgu2 for 0x364cc80)
    rel = "research/work-items/RE-011-node115-bridge-identity-batch-24"
    pkt = ROOT / rel
    out = WORK / "batch24-cgu2"
    shutil.rmtree(out, ignore_errors=True)
    home = out / "cargo-home"
    home.mkdir(parents=True)
    began = time.time()
    cmd = [
        "cargo", "+1.95.0", "rustc", "--offline", "--locked",
        "--manifest-path", str(pkt / "Cargo.toml"),
        "--target-dir", str(out / "target"), "--lib", "--profile", "cgu2",
        "--", "-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all",
        _remap_std(),
    ]
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    note = "cargo cgu2 ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out / "target")) if (out / "target").exists() else []
    _ingest(ledger, f"{rel}#cgu2", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # RE-001-bridge-vote-finish-53758a0 (0x53758a0)
    rel = "research/work-items/RE-001-bridge-vote-finish-53758a0"
    pkt = ROOT / rel
    out = WORK / "vote-finish"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -Awarnings",
               CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
         "--manifest-path", str(pkt / "harness/Cargo.toml")],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    if r.returncode != 0:
        vdir = ROOT / "src/node115-risk-spot-keyed-refresh/vendor"
        r = subprocess.run(
            ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
             "--config", f'source.vendored.directory="{vdir}"',
             "build", "--release", "--offline", "--locked",
             "--manifest-path", str(pkt / "harness/Cargo.toml")],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
    note = "cargo ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # RE-001-node115-list-writers (fields crate, cgu=3 for 0x5afebd0)
    rel = "research/work-items/RE-001-node115-list-writers"
    pkt = ROOT / rel
    out = WORK / "list-writers-fields"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-C save-temps -Awarnings", CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
         "--manifest-path", str(pkt / "fields/Cargo.toml"),
         "--config", 'profile.release.package."field-writers".codegen-units=3'],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    note = "fields cgu=3 ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, f"{rel}#fields-cgu3", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def run_staged_and_script_harnesses(ledger, keep=False):
    # RE-009-node115-i3910-step2-a (storage 0x2a978d0)
    rel = "research/work-items/RE-009-node115-i3910-step2-a"
    out = WORK / "step2a"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    try:
        m = _load_mod("step2a_build_bs", ROOT / rel / "build.py")
        m.build(out)
        note = "build.py ok"
    except Exception as exc:
        note = f"err: {exc}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # RE-015-node115-stream-f-logic-wave2-byte-matches (small.rs -> 0x457cf20)
    # RE-015-node115-stream-f-logic-wave3-byte-matches (small.rs -> 0x44e5f40)
    for rel, cname in [
        ("research/work-items/RE-015-node115-stream-f-logic-wave2-byte-matches", "stream_f_w2_small"),
        ("research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches", "stream_f_w3_small"),
    ]:
        pkt = ROOT / rel
        out = WORK / cname
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began = time.time()
        r = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", f"--crate-name={cname}",
             "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "relocation-model=pie",
             "-C", "codegen-units=1", "--emit=obj", "-o", str(out / f"{cname}.o"),
             str(pkt / "small.rs")],
            cwd=ROOT, capture_output=True, text=True,
        )
        note = "rustc small.rs ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(out)) if out.exists() else []
        _ingest(ledger, f"{rel}#small", objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)

    # RE-008-i3926-vote-payment-5afe850 (0x5afe850, 0x5afe9a0) - stage 2 levels below ROOT
    rel = "research/work-items/RE-008-i3926-vote-payment-5afe850"
    vp_dir = ROOT / "work/tmp-unwind-bs-vp"
    shutil.rmtree(vp_dir, ignore_errors=True)
    began = time.time()
    r = subprocess.run(
        ["bash", str(ROOT / rel / "build.sh"), "work/tmp-unwind-bs-vp"],
        cwd=ROOT, capture_output=True, text=True,
    )
    note = "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(vp_dir)) if vp_dir.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(vp_dir, ignore_errors=True)

    # RE-001-node115-residual-oracle-snapshot (0x517feb0) - stage 2 levels below ROOT
    rel = "research/work-items/RE-001-node115-residual-oracle-snapshot"
    os_dir = ROOT / "work/tmp-unwind-bs-os"
    shutil.rmtree(os_dir, ignore_errors=True)
    began = time.time()
    r = subprocess.run(
        ["bash", str(ROOT / rel / "build.sh"), "work/tmp-unwind-bs-os"],
        cwd=ROOT, capture_output=True, text=True,
    )
    note = "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(os_dir)) if os_dir.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(os_dir, ignore_errors=True)

    # RE-008-i3926-user-usd (0x5afce10) - stage 4 levels below ROOT matching verify.py
    rel = "research/work-items/RE-008-i3926-user-usd"
    pkt = ROOT / rel
    uu_dir = ROOT / "work/tmp-unwind-bs-uu"
    shutil.rmtree(uu_dir, ignore_errors=True)
    began = time.time()
    try:
        base_h = pkt.parent / "RE-008-node115-consensus-identity-batch-31/harness"
        model = pkt.parent / "RE-008-i3926-vote-payment-5afe850/payload.rs"
        p = uu_dir / "stage/harness"
        shutil.copytree(base_h, p)
        shutil.copytree(ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0", p / "rmp-local")
        f = p / "Cargo.toml"
        src = f.read_text().replace("../../../../src/node-runtime/vendor/rmp-serde-1.3.0", "rmp-local")
        f.write_text("".join(line + "\n" for line in src.splitlines() if "tikv" not in line))
        enc = p / "rmp-local/src/encode.rs"
        enc.write_text("".join(
            ("    #[inline(never)]\n" if "fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(self, name:" in line else "")
            + line for line in enc.read_text().splitlines(True)
        ))
        allocator = (pkt.parent / "RE-006-i3915-tracker-writers/probe.rs").read_text().split("fn main")[0]
        payload = "".join(
            line + "\n" for line in model.read_text().splitlines()[1:]
            if "global_allocator" not in line and "tikv" not in line
        )
        (p / "src/main.rs").write_text(allocator + payload.replace("destination:", "user:"))
        shutil.copyfile(pkt / "Cargo.lock", p / "Cargo.lock")
        env = dict(os.environ, RUSTFLAGS="-Csave-temps -Awarnings", CARGO_INCREMENTAL="0",
                   CARGO_TARGET_DIR=str((p / "target").resolve()), CARGO_BUILD_JOBS=JOBS)
        r = subprocess.run(
            ["cargo", "+1.95.0", "rustc", "--bin", "consensus_rmp_batch31", "--target", TRIPLE,
             "--manifest-path", str(p / "Cargo.toml"), "--offline", "--locked", "--release",
             "--quiet", "--", "-Clinker=true"],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(p / "target")) if (p / "target").exists() else []
    except Exception as exc:
        note = f"err: {exc}"
        objs = []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(uu_dir, ignore_errors=True)

    # RE-011-i3917-withdrawal-un (0x5afd850)
    rel = "research/work-items/RE-011-i3917-withdrawal-un"
    pkt = ROOT / rel
    out = WORK / "withdrawal-un"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    try:
        base_w = pkt.parent / "RE-008-i3928-stake-writers-115"
        vendor = (ROOT / "src/node-runtime/vendor").resolve()
        shutil.copyfile(base_w / "Cargo.toml", out / "Cargo.toml")
        shutil.copyfile(pkt / "Cargo.lock", out / "Cargo.lock")
        src = (base_w / "probe.rs").read_text().split("use std::collections")[0]
        for old, new in (("Time", "Address"), ("[u32; 3]", "[u8; 20]"), ("UserDelegation", "UserNumber"),
                         ('"t"', '"u"'), ('"w"', '"n"'), ("timed", "write_row"),
                         ("time", "address"), ("wei", "number")):
            src = src.replace(old, new)
        (out / "probe.rs").write_text(src)
        home = out / "cargo-home"
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_INCREMENTAL="0",
                   CARGO_TARGET_DIR=str((out / "target").resolve()), CARGO_BUILD_JOBS=JOBS)
        r = subprocess.run(
            ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
             "--config", f'source.vendored.directory="{vendor}"', "rustc", "--target", TRIPLE,
             "--manifest-path", str(out / "Cargo.toml"), "--offline", "--locked", "--release",
             "--quiet", "--", "--emit=obj", "-Csave-temps", "-Awarnings"],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(out / "target")) if (out / "target").exists() else []
    except Exception as exc:
        note = f"err: {exc}"
        objs = []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # RE-010-i3917-bridge-digest-rows (0x3dad1a0, 0x3dbf460, 0x3dd51f0)
    rel = "research/work-items/RE-010-i3917-bridge-digest-rows"
    out = WORK / "digest-rows"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    try:
        wc_dir = str(ROOT / "research/work-items/RE-010-i3917-bridge-withdrawal-collect")
        ap_dir = str(ROOT / "research/work-items/RE-010-i3917-bridge-append-cleanup")
        dr_dir = str(ROOT / rel)
        orig_path = list(sys.path)
        orig_mods = {k: sys.modules.get(k) for k in ("compare", "append", "census")}
        try:
            for k in ("compare", "append", "census"):
                sys.modules.pop(k, None)
            sys.path[:0] = [dr_dir, ap_dir, wc_dir]
            import append as ap_append
            import census as dr_census
            import compare as wc_compare
            dr_census.inner(out / "inner_3", 3)
            dr_census.inner(out / "inner_4", 4)
            dr_census.inner(out / "inner_4p", 4, payload=True)
            wc_compare.build(out / "dr_outer_5", "outer", 5)
            ap_append.build(out / "ap_u4", 4)
            note = "census.inner + outer_5 + append.build(4) ok"
        finally:
            sys.path[:] = orig_path
            for k, v in orig_mods.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
    except Exception as exc:
        note = f"err: {exc}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # RE-010-i3917-bridge-voter-vectors (0x3daacf0, 0x3dd9f10, 0x5b81970)
    rel = "research/work-items/RE-010-i3917-bridge-voter-vectors"
    out = WORK / "voter-vectors"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    try:
        model_dir = ROOT / "research/work-items/RE-005-node115-error-drop-glue/candidate"
        trackers = ROOT / "research/work-items/RE-011-i3917-bridge-signature-trackers/probe"
        counts = ROOT / "research/work-items/RE-010-i3917-bridge-outstanding-counts"
        finalized = ROOT / "research/work-items/RE-010-i3917-bridge-finalized-flow"
        linked_dir = ROOT / "research/work-items/RE-010-i3917-bridge-linked-decisions"
        steps_dir = ROOT / "research/work-items/RE-010-i3917-bridge-vote-steps"
        collect_dir = ROOT / rel

        shutil.copytree(model_dir, out, ignore=shutil.ignore_patterns("target"))
        base_rs = (trackers / "base/src/lib.rs").read_text()
        base_rs = base_rs[:base_rs.index("fn add(a: usize, b: usize)")] + (counts / "add.rs").read_text()
        base_rs += (ROOT / "research/work-items/RE-011-i3917-bridge-withdrawal-count/tree_next.rs").read_text()
        base_rs = base_rs.replace("Self::Large(rows) => rows.next(),", "Self::Large(rows) => tree_next(rows),")
        base_rs = base_rs.replace("    #[inline]\n    fn next(", "    fn next(")
        (out / "base.rs").write_text(base_rs)
        entry = (ROOT / "research/work-items/RE-001-node115-l1map-payload-inserts/entry.rs").read_text()
        btxt = (out / "base.rs").read_text()
        st = btxt.index("    pub fn insert(&mut self, key:")
        en = btxt.index("    /// Node #115", st)
        ins = entry[entry.index("    pub fn insert(&mut self, key:"):entry.index("    #[inline]\n    fn demote")]
        btxt = btxt[:st] + ins + btxt[en:]
        st = btxt.index("    pub fn get_mut(&mut self)")
        en = btxt.index("    #[inline(always)]", st)
        row_s = entry[entry.index("    fn row_mut"):entry.index("    fn insert(&mut self, value")]
        acc_s = entry[entry.index("    pub fn get_mut(&mut self)"):entry.index("\n}\n\nimpl<K: Ord, V> L1Map")]
        btxt = btxt[:st] + row_s + acc_s + "\n" + btxt[en:]
        st = btxt.index("    #[inline(always)]\n    pub fn insert_entry")
        en = btxt.index("\n}\n\nimpl<'a, K: Ord, V> Entry", st)
        sig_s = entry[entry.index("    fn insert_entry"):entry.index("        #[cfg(all")]
        bdy_s = entry[entry.index("            let (ring, tree)"):entry.index("        #[cfg(control)]")]
        (out / "base.rs").write_text(
            btxt[:st] + sig_s.replace("fn insert_entry", "pub fn insert_entry") + bdy_s + btxt[en:]
        )

        tags = (model_dir / "src/tags.rs").read_text()
        tags = tags.replace("pub enum Error {", "pub enum Failure {").replace("E0([u64; 11])", "E0([u128; 6])")
        (out / "src/tags.rs").write_text(tags)
        shutil.copyfile(ROOT / "src/bridge/src/vote_decision.rs", out / "src/decision.rs")

        s = (trackers / "src/main.rs").read_text()
        start = s.index("pub mod tally {")
        s = s[:start] + (counts / "tally.rs").read_text() + s[s.index("#[derive(", start):]
        fin = (ROOT / "research/work-items/RE-010-i3917-bridge-finalized-count/finalized.rs").read_text()
        s = s.replace("fn main() {", fin + "\nfn main() {\n    black_box(a368c5b0 as *const ());")
        lib = (model_dir / "src/lib.rs").read_text()
        s = (s[:s.index("use std::alloc")] + "use std::collections::BTreeSet;\nuse std::hint::black_box;\n"
             + lib[lib.index("mod galloc"):lib.index("include!")] + s[s.index("pub mod signer"):])
        s = s[:s.index("    #[repr(u16)]")] + '    include!("tags.rs");\n' + s[s.index("    impl Sets {"):]
        s = s.replace("Failure::MissingEpoch", "Failure::E155")
        first = s.index("#[no_mangle]\n#[inline(never)]\nfn a368b9d0")
        s = s[:first] + (linked_dir / "trackers.rs").read_text() + s[s.index("#[cfg(test)]", first):]
        s = s.replace("pub struct Signers", "#[derive(Clone, Copy)] pub struct Signers")
        s = s.replace("        key: K,\n        digest: D,", "        key: &K,\n        digest: &D,")
        s = s.replace("Option<(Votes<A, B, V>, D)>", "Option<(L1Map<A, V>, L1Map<B, V>, D)>")
        s = s.replace("Some((votes, d))", "Some((votes.first, votes.second, d))")
        s = s.replace(
            "fn main() {",
            "fn main() {\n    black_box((vote_deposit as *const (), vote_epoch as *const (), vote_withdrawal as *const ()));",
        )
        s += "\nmod decision;\nmod wrappers {\n" + (linked_dir / "wrappers.rs").read_text() + "\n}\nuse wrappers::*;\n"
        policy = (steps_dir / "policy.rs").read_text()
        s = s.replace(policy, "pub use hard_quorum_policy::NoVoter;\n")
        q_start = s.index("    fn quorum<R>")
        q_end = s.index("\n}", q_start)
        s = s[:q_start] + (collect_dir / "quorum.rs").read_text().rstrip() + s[q_end:]

        alloc_shim = (ROOT / "research/work-items/RE-006-i3915-tracker-writers/probe.rs").read_text().split("fn main")[0]
        stubs = (
            "mod anyhow { pub struct Error(pub *mut ()); unsafe impl Send for Error {} unsafe impl Sync for Error {} }\n"
            "mod bytes { pub struct Bytes(pub *const u8, pub usize, pub *mut (), pub *mut ()); }\n"
            "mod rmp_serde { pub mod decode { pub struct Error(pub [u64; 3]); } pub mod encode { pub struct Error(pub [u64; 3]); } }\n"
            "mod serde_json { pub struct Error(pub Box<u64>); }\n"
        )
        ga_start = s.index("mod galloc")
        ga_end = s.index("pub mod signer")
        s = s[:ga_start] + "\n" + alloc_shim + "\n" + stubs + "\n" + s[ga_end:]
        (out / "src/main.rs").write_text(s)

        subprocess.run(
            ["rustc", "+1.95.0", "--crate-type=rlib", "--crate-name=base", "--edition=2024",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "base.rs"],
            cwd=out, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib",
             "--crate-name=hard_quorum_policy", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Cembed-bitcode=yes", str(steps_dir / "policy.rs")],
            cwd=out, check=True, capture_output=True, text=True,
        )
        r = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--crate-name=node115_error_drop",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=2",
             "-Csave-temps", "-Clinker=true", "-Awarnings",
             "--extern", "base=libbase.rlib",
             "--extern", "hard_quorum_policy=libhard_quorum_policy.rlib",
             "-o", str(out / "node115_error_drop"), "src/main.rs"],
            cwd=out, capture_output=True, text=True,
        )
        note = "rustc standalone ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    except Exception as exc:
        note = f"err: {exc}"
    objs = list(compare.objects(out)) if out.exists() else []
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
            run_cargo_harnesses(ledger, args.keep)
            run_staged_and_script_harnesses(ledger, args.keep)
        if args.report:
            out = sweep.report(ledger, target, prior, owners, starts)
            print("REPORT:", json.dumps(out["totals"], indent=1, sort_keys=True), flush=True)
        return
    rows, dropped, totals = sweep.check(target)
    print(f"{rows} windows rechecked against #115 ({dropped} no longer registered bridge/storage)")
    print(json.dumps(totals, indent=1, sort_keys=True))
    ctrl = sweep.controls(target)
    for name, outcome in ctrl:
        print(f"control: {name}: {outcome}")
    unwind.require(all(o == "rejected" for _, o in ctrl), "a negative control was accepted")


if __name__ == "__main__":
    main()
