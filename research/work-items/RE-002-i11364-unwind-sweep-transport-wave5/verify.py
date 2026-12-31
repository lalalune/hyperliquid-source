#!/usr/bin/env python3
"""Transport unwind sweep, wave 5: close the remaining 26 no-verdict transport
unwind windows (9 first-party + 17 dependency-tagged) plus upgrade 0x4785a10
from padding to equal -> 551/551 (100.0%) transport unwind coverage, 245/245
(100.0%) first-party transport all equal (#3911, #11364).

  verify.py                    recheck results.tsv against #115 without a compiler, plus negative controls
  verify.py --sweep --report   rebuild all owning packets (offline rustc 1.95.0) and rewrite results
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


def all_transport_starts():
    return {
        w["start"]
        for w in sweep.byte_progress.load_registry(ROOT)["windows"]
        if w.get("target", "node115") == "node115" and w.get("component") == "transport"
    }


sweep.transport_starts = all_transport_starts
check = sweep.check
controls = sweep.controls
WORK = Path(os.environ.get("UNWIND_SWEEP_WORK", ROOT / "work/unwind-sweep-transport-wave5"))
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
    print(f"[wave5] {label}: {len(objs)} objects -> {json.dumps(res, sort_keys=True)} ({note})", flush=True)
    return res


def _git_archive_extract(rev, paths, dest):
    dest.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "archive", rev, "--", *paths]
    p1 = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p2 = subprocess.Popen(["tar", "-x", "-C", str(dest)], stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p1.stdout.close()
    _, err2 = p2.communicate()
    _, err1 = p1.communicate()
    if p1.returncode != 0 or p2.returncode != 0:
        raise RuntimeError(f"git archive {rev} failed: {(err1 + err2).decode(errors='replace')[:180]}")


def run_fast_own_packets(ledger, keep=False):
    # 1. RE-012-i3911-rate-buckets-new-4784130 (0x4784130)
    # 2. RE-012-i3911-rate-buckets-tracker-load-477dea0 (0x477dea0)
    for rel, bin_name in [
        ("research/work-items/RE-012-i3911-rate-buckets-new-4784130", "rate-buckets-new-4784130"),
        ("research/work-items/RE-012-i3911-rate-buckets-tracker-load-477dea0", "rate-buckets-tracker-477dea0"),
    ]:
        pkt = ROOT / rel
        out = WORK / pkt.name
        shutil.rmtree(out, ignore_errors=True)
        home, tdir = out / "cargo-home", out / "target"
        home.mkdir(parents=True)
        began = time.time()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(tdir), CARGO_BUILD_JOBS=JOBS)
        r = subprocess.run(
            ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
             "--manifest-path", str(pkt / "harness/Cargo.toml"),
             "--bin", bin_name, "--", "-Csave-temps", "-Clinker=true", "-Awarnings"],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(tdir)) if tdir.exists() else []
        _ingest(ledger, rel, objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)

    # 3. RE-001-i11390-p03-ipref-set-debug-entries (0x50edbc0)
    rel = "research/work-items/RE-001-i11390-p03-ipref-set-debug-entries"
    out = WORK / "ipref-set-debug-entries"
    shutil.rmtree(out, ignore_errors=True)
    home, tdir = out / "cargo-home", out / "target"
    home.mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(tdir), RUSTFLAGS="-Csave-temps -Awarnings", CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
         "--manifest-path", str(ROOT / rel / "harness/Cargo.toml")],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    note = "cargo ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(tdir)) if tdir.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 4. RE-012-i3911-decode-cleanups (0x57d8f30)
    rel = "research/work-items/RE-012-i3911-decode-cleanups"
    out = WORK / "decode-cleanups"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    r = subprocess.run(
        ["rustc", "+1.95.0", "--target", TRIPLE, "--edition=2021", "--crate-type", "staticlib",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true", "-Clto=thin",
         "-Ccodegen-units=1", "-Csave-temps", str(ROOT / rel / "probe.rs")],
        cwd=out, capture_output=True, text=True,
    )
    note = "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 5. RE-002-node115-tokio-lz4-first-row-link (0x4782260)
    rel = "research/work-items/RE-002-node115-tokio-lz4-first-row-link"
    out = WORK / "tokio-lz4-first-row"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    r = subprocess.run(
        ["rustc", "+1.95.0", "--edition=2024", "--crate-name", "drain", "--crate-type", "lib",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=8",
         "--emit=obj", "--out-dir", str(out), str(ROOT / rel / "probe.rs")],
        cwd=ROOT, capture_output=True, text=True,
    )
    note = "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 6. RE-012-i3911-delay-collect (0x477cb30, 0x477c6b0)
    rel = "research/work-items/RE-012-i3911-delay-collect"
    out = WORK / "delay-collect"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--bin", "report-rows", "--offline", "--locked", "--release",
         "--manifest-path", str(ROOT / rel / "Cargo.toml"), "--", "-Csave-temps", "-Awarnings"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def run_build_sh_and_4of4_packets(ledger, keep=False):
    # 7. RE-012-i3906-greeting-result-drop (0x26aa030)
    # 8. RE-007-node115-p03-consensus-msg-drop (0x26b0c40)
    for rel in [
        "research/work-items/RE-012-i3906-greeting-result-drop",
        "research/work-items/RE-007-node115-p03-consensus-msg-drop",
    ]:
        pkt = ROOT / rel
        out = WORK / pkt.name
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began = time.time()
        r = subprocess.run(["bash", str(pkt / "build.sh"), str(out)], cwd=ROOT, capture_output=True, text=True)
        note = "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(out)) if out.exists() else []
        _ingest(ledger, rel, objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)

    # 9. RE-002-i11389-p12-profile-sites-drop (0x2a03490)
    rel = "research/work-items/RE-002-i11389-p12-profile-sites-drop"
    pkt = ROOT / rel
    out = WORK / pkt.name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-Csave-temps -Awarnings", CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
        cwd=pkt / "harness", env=env, capture_output=True, text=True,
    )
    note = "cargo ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, rel, objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 9b. RE-006-node115-transport-4of4-dec24-unwind-wave5 (two-pass: 0x232b860, 0x58238a0; getters: 0x4785a10)
    rel = "research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave5"
    sp = importlib.util.spec_from_file_location("transport_4of4_w5", ROOT / rel / "verify.py")
    mod = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(mod)
    for hname, fn in [("two-pass", mod.two_pass), ("getters", mod.getters)]:
        out = WORK / f"4of4-w5-{hname}"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began = time.time()
        objs = []
        try:
            genv = dict(
                os.environ,
                CARGO_BUILD_JOBS=JOBS,
                CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(
                    ROOT / "research/work-items/RE-012-i3911-gossip-exchange-poll/cc"
                ),
            )
            dirs = fn(out, genv)
            for d in dirs:
                objs.extend(compare.objects(Path(d)))
            note = f"{hname} ok"
        except Exception as exc:
            note = f"err: {exc}"
        _ingest(ledger, f"{rel}#{hname}", objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)


def run_shared_net_utils_probes(ledger, keep=False):
    # Shared deps from RE-012-node115-client-write-poll-partial/build.sh
    # Feeds: p20-client-drop (0x5954270), tokio-optional-stream-link (0x5b26b00),
    #        tokio-lz4-collector-link (0x477d970), hashbrown-rate-growth-link (0x4ef9b70),
    #        hashbrown-rate-collectors-link (0x5b6e420)
    base_out = WORK / "shared-client-partial"
    shutil.rmtree(base_out, ignore_errors=True)
    base_out.mkdir(parents=True)
    tdir = base_out / "t"
    began = time.time()
    r0 = subprocess.run(
        ["sh", str(ROOT / "research/work-items/RE-012-node115-client-write-poll-partial/build.sh"), str(tdir)],
        cwd=ROOT, capture_output=True, text=True,
    )
    deps = tdir / "release/deps"
    if r0.returncode != 0 or not deps.exists():
        _ingest(ledger, "shared-client-partial", [], f"exit {r0.returncode}: {_tail(r0)}", time.time() - began)
        if not keep:
            shutil.rmtree(base_out, ignore_errors=True)
        return

    net = next(deps.glob("libnet_utils-*.rlib"))
    alloc = next(deps.glob("libtikv_jemallocator-*.rlib"))

    # 10a. RE-002-i11389-p20-client-drop (0x5954270)
    rel = "research/work-items/RE-002-i11389-p20-client-drop"
    o = base_out / "p20-client-drop"
    o.mkdir(parents=True)
    t1 = time.time()
    r = subprocess.run(
        ["rustc", "+1.95.0", "--edition=2024", "-Ccodegen-units=8", "-Copt-level=3", "-Coverflow-checks=yes",
         "--extern", f"tikv_jemallocator={alloc}", "--extern", f"net_utils={net}",
         "-L", f"dependency={deps}", "--emit=obj", "--out-dir", str(o), str(ROOT / rel / "client.rs")],
        cwd=ROOT, capture_output=True, text=True,
    )
    _ingest(ledger, rel, list(compare.objects(o)), "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)

    # 10b. RE-002-node115-tokio-optional-stream-link (0x5b26b00)
    rel = "research/work-items/RE-002-node115-tokio-optional-stream-link"
    o = base_out / "tokio-optional-stream"
    o.mkdir(parents=True)
    t1 = time.time()
    r = subprocess.run(
        ["bash", str(ROOT / rel / "build.sh"), str(deps), str(o)],
        cwd=ROOT, capture_output=True, text=True,
    )
    _ingest(ledger, rel, list(compare.objects(o)), "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)

    # 10c. RE-002-node115-tokio-lz4-collector-link (0x477d970)
    rel = "research/work-items/RE-002-node115-tokio-lz4-collector-link"
    o = base_out / "tokio-lz4-collector"
    o.mkdir(parents=True)
    t1 = time.time()
    r = subprocess.run(
        ["sh", str(ROOT / rel / "build.sh"), str(deps), str(o)],
        cwd=ROOT, capture_output=True, text=True,
    )
    _ingest(ledger, rel, list(compare.objects(o)), "build.sh ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)

    # 10d. RE-002-node115-hashbrown-rate-growth-link (0x4ef9b70)
    rel = "research/work-items/RE-002-node115-hashbrown-rate-growth-link"
    o = base_out / "rate-growth"
    t1 = time.time()
    notes = []
    for mode in ("unwind", "abort"):
        mo = o / mode
        mo.mkdir(parents=True)
        r = subprocess.run(
            ["rustc", "+1.95.0", "--edition=2024", "--crate-name", "growth",
             "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps",
             "--extern", f"tikv_jemallocator={alloc}", "-L", f"dependency={deps}",
             "--out-dir", str(mo), str(ROOT / rel / "growth.rs"),
             "-Ccodegen-units=16", "-Cllvm-args=-inlinehint-threshold=290", f"-Cpanic={mode}"],
            cwd=ROOT, capture_output=True, text=True,
        )
        notes.append(f"{mode}:ok" if r.returncode == 0 else f"{mode}:exit {r.returncode}")
    _ingest(ledger, rel, list(compare.objects(o)), ",".join(notes), time.time() - t1)

    # 10e. RE-002-node115-hashbrown-rate-collectors-link (0x5b6e420)
    rel = "research/work-items/RE-002-node115-hashbrown-rate-collectors-link"
    o = base_out / "rate-collectors"
    o.mkdir(parents=True)
    t1 = time.time()
    r = subprocess.run(
        ["rustc", "+1.95.0", "--edition=2024", "--crate-name", "collect_rows",
         "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps",
         "--extern", f"tikv_jemallocator={alloc}", "-L", f"dependency={deps}",
         "--out-dir", str(o), str(ROOT / rel / "collect_rows.rs"), "-Ccodegen-units=16"],
        cwd=ROOT, capture_output=True, text=True,
    )
    _ingest(ledger, rel, list(compare.objects(o)), "rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)

    if not keep:
        shutil.rmtree(base_out, ignore_errors=True)


def run_pinned_history_packets(ledger, keep=False):
    # 11. Pinned commit 224d1a3020521d27d75dfd5ea79575ed3e97e55c:
    #     - RE-012-node115-report-json -> report-lines (0x476f710, 0x2d4e520, 0x476f4a0, 0x476f920) & lz4-rows (0x4776de0)
    #     - RE-012-node115-timed-acquire#cgu3 (0x476fb90)
    rev1 = "224d1a3020521d27d75dfd5ea79575ed3e97e55c"
    out = WORK / "pinned-224d1a30"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    try:
        _git_archive_extract(
            rev1,
            [
                "src",
                "research/work-items/RE-012-node115-report-json",
                "research/work-items/RE-012-node115-tcp-reports",
                "research/work-items/RE-012-node115-report-lines",
                "research/work-items/RE-012-node115-lz4-rows",
                "research/work-items/RE-012-node115-timed-acquire",
            ],
            out,
        )
        # 11a. report-json -> report-lines + lz4-rows
        tdir = out / "target-report-json"
        msg = out / "report-json-messages.json"
        env = dict(os.environ, RUSTFLAGS="-Csave-temps -Awarnings", CARGO_TARGET_DIR=str(tdir), CARGO_BUILD_JOBS=JOBS)
        r0 = subprocess.run(
            ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--features", "raw-value",
             "--manifest-path", str(out / "research/work-items/RE-012-node115-report-json/Cargo.toml"),
             "--message-format=json"],
            cwd=out, env=env, capture_output=True, text=True,
        )
        msg.write_text(r0.stdout, encoding="utf-8")
        if r0.returncode == 0:
            _ingest(ledger, "research/work-items/RE-012-node115-report-json#224d1a30", list(compare.objects(tdir)), "cargo ok", time.time() - began)
            # report-lines (0x476f710, 0x2d4e520, 0x476f4a0, 0x476f920)
            rel = "research/work-items/RE-012-node115-report-lines"
            probe = out / "probe-lines"
            probe.mkdir(parents=True)
            t1 = time.time()
            r = subprocess.run(
                [sys.executable, "-B", str(out / rel / "build.py"), str(tdir), str(msg), str(probe)],
                cwd=out, capture_output=True, text=True,
            )
            _ingest(ledger, f"{rel}#224d1a30", list(compare.objects(probe)), "build.py ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)

            # lz4-rows (0x4776de0)
            rel = "research/work-items/RE-012-node115-lz4-rows"
            rows = out / "probe-rows"
            rows.mkdir(parents=True)
            t1 = time.time()
            r = subprocess.run(
                [sys.executable, "-B", str(out / rel / "build.py"), str(msg), str(rows)],
                cwd=out, capture_output=True, text=True,
            )
            _ingest(ledger, f"{rel}#224d1a30", list(compare.objects(rows)), "build.py ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)
        else:
            _ingest(ledger, "research/work-items/RE-012-node115-report-json#224d1a30", [], f"exit {r0.returncode}: {_tail(r0)}", time.time() - began)

        # 11b. timed-acquire#cgu3 (0x476fb90)
        rel = "research/work-items/RE-012-node115-timed-acquire"
        pkt = out / rel
        tdir2 = out / "target-timed-acquire-3"
        t1 = time.time()
        env2 = dict(
            os.environ,
            CARGO_TARGET_DIR=str(tdir2),
            RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils -Awarnings",
            CARGO_BUILD_JOBS=JOBS,
        )
        r = subprocess.run(
            ["cargo", "+1.95.0", "build", "--config", "profile.release.package.ip-admission.codegen-units=3",
             "--manifest-path", str(pkt / "Cargo.toml"), "--offline", "--locked", "--release", "--bin", "ip-admission"],
            cwd=out, env=env2, capture_output=True, text=True,
        )
        _ingest(ledger, f"{rel}#cgu3", list(compare.objects(tdir2)) if tdir2.exists() else [],
                "cargo cgu3 ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)
    except Exception as exc:
        _ingest(ledger, f"pinned-{rev1[:8]}", [], f"err: {exc}", time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 12. Pinned commit 3dd891ad20024d60c356abac170858aad6439abc:
    #     - RE-012-node115-receive-select (0x2ce0de0)
    #     - RE-012-node115-frame-read (0x5a45960)
    rev2 = "3dd891ad20024d60c356abac170858aad6439abc"
    out = WORK / "pinned-3dd891ad"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    try:
        _git_archive_extract(
            rev2,
            [
                "src",
                "research/work-items/RE-012-node115-receive-select",
                "research/work-items/RE-012-node115-frame-read",
            ],
            out,
        )
        for rel, extra_args in [
            ("research/work-items/RE-012-node115-receive-select", ["--bin", "stream", "--", "-Ccodegen-units=6"]),
            ("research/work-items/RE-012-node115-frame-read", []),
        ]:
            tdir = out / ("target-" + Path(rel).name)
            t1 = time.time()
            env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS="-Csave-temps -Awarnings", CARGO_BUILD_JOBS=JOBS)
            cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--manifest-path", str(out / rel / "Cargo.toml")] + extra_args
            r = subprocess.run(cmd, cwd=out, env=env, capture_output=True, text=True)
            _ingest(ledger, f"{rel}#3dd891ad", list(compare.objects(tdir)) if tdir.exists() else [],
                    "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}", time.time() - t1)
    except Exception as exc:
        _ingest(ledger, f"pinned-{rev2[:8]}", [], f"err: {exc}", time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    # 13. RE-002-node115-tokio-retry-cancel-link (0x2ab0370, pinned ff53c67b6ab)
    rel = "research/work-items/RE-002-node115-tokio-retry-cancel-link"
    src_rel = "research/work-items/RE-012-node115-listen-bind"
    base_rev = "ff53c67b6ab5d5aa795b390ecdc403e94ff112d2"
    out = WORK / "tokio-retry-cancel"
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    try:
        _git_archive_extract(base_rev, ["src", src_rel], out)
        main_rs = out / src_rel / "src/main.rs"
        txt = main_rs.read_text(encoding="utf-8")
        needle = "    black_box(drop_in_place"
        idx = txt.index(needle)
        txt = txt[:idx] + "    black_box(drop_in_place::<Option<String>> as *const ());\n" + txt[idx:]
        main_rs.write_text(txt, encoding="utf-8")
        bdir = out / "build"
        env = dict(os.environ, CARGO_TARGET_DIR=str(bdir), RUSTFLAGS="-Csave-temps -Awarnings", CARGO_BUILD_JOBS=JOBS)
        r = subprocess.run(
            ["cargo", "+1.95.0", "rustc", "--manifest-path", str(out / src_rel / "Cargo.toml"),
             "--bin", "listen-bind", "--offline", "--release", "--locked", "--", "-Ccodegen-units=8"],
            cwd=out, env=env, capture_output=True, text=True,
        )
        note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {_tail(r)}"
        objs = list(compare.objects(bdir)) if bdir.exists() else []
    except Exception as exc:
        note = f"err: {exc}"
        objs = []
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
        transport = all_transport_starts()
        prior = committed_prior(target)
        owners = sweep.upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        if args.sweep:
            run_fast_own_packets(ledger, args.keep)
            run_build_sh_and_4of4_packets(ledger, args.keep)
            run_shared_net_utils_probes(ledger, args.keep)
            run_pinned_history_packets(ledger, args.keep)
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
