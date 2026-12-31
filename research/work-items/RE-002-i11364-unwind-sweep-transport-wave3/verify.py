#!/usr/bin/env python3
"""Transport unwind sweep, wave 3: 19 owning transport packets (RE-006 dec24 polls/sends/factory,
maybe_block_in_place waves 1-3, whole-transport-proof owned-lock, wire-signature encoders,
tcp-greeting-writer, lock-drop with -Csave-temps, tcp-reports, rate-buckets, rate-charge,
tcp-stream-polls, rwlock-delay-entry, and lock-profiles) (#3911, #11364).

  verify.py                    recheck results.tsv against #115 without a compiler, plus negative controls
  verify.py --sweep --report   rebuild all 19 packets (offline rustc 1.95.0) and rewrite results
"""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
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
WORK = Path(os.environ.get("UNWIND_SWEEP_WORK", ROOT / "work/unwind-sweep-transport-wave3"))
base.WORK = WORK


def committed_prior(target):
    """Best verdict per window over every committed ledger except this packet (idempotent)."""
    mine = str((HERE / "results.tsv").relative_to(ROOT))
    return {
        va: rec["result"]
        for va, rec in sweep.unwind_registry.import_ledgers(target, ROOT, exclude=(mine,)).items()
    }


sweep.committed_prior = committed_prior
check, controls = sweep.check, sweep.controls

JOBS = os.environ.get("CARGO_BUILD_JOBS", "8")
TRIPLE = "x86_64-unknown-linux-gnu"

DEC24_CARGO_PACKETS = [
    "RE-006-i3911-transport-dec24-frame-poll",
    "RE-006-i3911-transport-dec24-listener-frame-poll",
    "RE-006-i3911-transport-dec24-tcp-client-polls",
]

MAYBE_BLOCK_SINGLE = [
    "RE-012-i3911-rwlock-maybe-block-in-place",
    "RE-012-i3911-net-utils-maybe-block-in-place-wave2",
]

CARGO_HARNESSES = [
    "research/work-items/RE-012-node115-tcp-reports/lz4-poll",
    "research/work-items/RE-012-node115-tcp-reports/traffic-poll",
    "research/work-items/RE-012-node115-rate-buckets",
    "research/work-items/RE-012-node115-tcp-stream-polls",
    "research/work-items/RE-012-i3911-rwlock-delay-entry",
    "research/work-items/RE-012-node115-lock-profiles",
    "research/work-items/RE-012-node115-rate-charge",
]


def _ingest(ledger, label, objs, note, elapsed):
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        res = ledger.add_objects(label, objs, note, elapsed)
    finally:
        compare.SAME = same
    print(f"[wave3] {label}: {len(objs)} objects -> {json.dumps(res, sort_keys=True)} ({note})", flush=True)
    return res


def run_dec24_packets(ledger, keep=False):
    for name in DEC24_CARGO_PACKETS:
        pkt = ROOT / "research/work-items" / name
        stage = ROOT / "work" / f"w3-{name}"
        shutil.rmtree(stage, ignore_errors=True)
        src = stage / "packet/source"
        shutil.copytree(pkt / "source", src)
        home, out = stage / "cargo-home", stage / "target"
        home.mkdir(parents=True)
        began = time.time()
        env = dict(
            os.environ,
            CARGO_HOME=str(home),
            CARGO_TARGET_DIR=str(out),
            RUSTFLAGS="-Csave-temps -Clinker=true -Awarnings",
            CARGO_BUILD_JOBS=JOBS,
        )
        r = subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
            cwd=src, env=env, capture_output=True, text=True,
        )
        tail = (r.stderr.strip().splitlines() or [""])[-1][:180]
        note = "cargo dec24 ok" if r.returncode == 0 else f"exit {r.returncode}: {tail}"
        objs = list(compare.objects(out)) if out.exists() else []
        _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(stage, ignore_errors=True)

    name = "RE-006-i3911-transport-dec24-metered-sends"
    pkt = ROOT / "research/work-items" / name
    stage = ROOT / "work" / f"w3-{name}"
    shutil.rmtree(stage, ignore_errors=True)
    src = stage / "packet/source"
    shutil.copytree(pkt / "source", src)
    home, out = stage / "cargo-home", stage / "target"
    home.mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), CARGO_BUILD_JOBS=JOBS)
    r = subprocess.run(
        ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--bin", "probe",
         "--", "-Csave-temps", "-Cllvm-args=-inline-threshold=275"],
        cwd=src, env=env, capture_output=True, text=True,
    )
    tail = (r.stderr.strip().splitlines() or [""])[-1][:180]
    note = "cargo rustc ok" if r.returncode == 0 else f"exit {r.returncode}: {tail}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(stage, ignore_errors=True)

    name = "RE-006-i3911-transport-dec24-rw-action-factory"
    pkt = ROOT / "research/work-items" / name
    stage = WORK / "dec24" / name
    shutil.rmtree(stage, ignore_errors=True)
    src = stage / "source"
    shutil.copytree(pkt / "source", src)
    (src / "out").mkdir()
    (stage / "cargo-home").mkdir(parents=True)
    began = time.time()
    env = dict(os.environ, CARGO_HOME=str(stage / "cargo-home"))
    rc_base = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
               "-L", "out", "--out-dir", "out"]
    rc_lib = rc_base + ["--crate-type=rlib", "-Clinker-plugin-lto", "-Ccodegen-units=16"]
    cmds = [
        rc_lib + ["base.rs"],
        rc_lib + ["observer.rs"],
        rc_lib + ["--extern", "base=out/libbase.rlib", "--extern", "observer=out/libobserver.rlib", "locks.rs"],
        rc_base + ["-Clto=thin", "-Csave-temps", "-Clinker=true", "--extern", "locks=out/liblocks.rlib", "main.rs"],
    ]
    ok, note = True, "rustc ThinLTO ok"
    for cmd in cmds:
        r = subprocess.run(cmd, cwd=src, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            ok = False
            note = f"exit {r.returncode}: {(r.stderr.strip().splitlines() or [''])[-1][:180]}"
            break
    objs = list(compare.objects(src / "out")) if ok else []
    _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(stage, ignore_errors=True)


def run_maybe_block_packets(ledger, keep=False):
    for name in MAYBE_BLOCK_SINGLE:
        pkt = ROOT / "research/work-items" / name
        out = WORK / "mbip" / name
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        dep_target = out / "cargo-deps"
        work_dir = out / "objs"
        work_dir.mkdir()
        began = time.time()
        env = dict(os.environ, CARGO_TARGET_DIR=str(dep_target),
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS="64", CARGO_NET_OFFLINE="true")
        r1 = subprocess.run(
            ["cargo", "+1.95.0", "build", "--manifest-path", str(pkt / "Cargo.toml"),
             "--offline", "--locked", "--release", f"-j{JOBS}"],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        objs = []
        if r1.returncode != 0:
            note = f"cargo exit {r1.returncode}"
        else:
            deps_dir = dep_target / "release/deps"
            tokios = sorted(deps_dir.glob("libtokio-*.rlib"))
            common = [
                "--edition=2024", "-C", "opt-level=3", "-C", "codegen-units=4",
                "-C", "overflow-checks=yes", "-C", "save-temps",
                "--out-dir", str(work_dir), "-L", f"dependency={deps_dir}",
            ]
            r2 = subprocess.run(
                ["rustc", "+1.95.0", "--crate-name", "blocking", "--crate-type", "rlib",
                 *common, "-C", "embed-bitcode=yes", "-C", "relocation-model=pie",
                 "--extern", f"tokio={tokios[0]}", str(pkt / "lib.rs")],
                cwd=ROOT, env=env, capture_output=True, text=True,
            )
            r3 = subprocess.run(
                ["rustc", "+1.95.0", "--crate-name", "driver", *common, "-C", "lto=thin",
                 "--extern", f"blocking={work_dir / 'libblocking.rlib'}", str(pkt / "driver.rs")],
                cwd=ROOT, env=env, capture_output=True, text=True,
            ) if r2.returncode == 0 else r2
            note = "rustc ThinLTO ok" if r3.returncode == 0 else f"exit {r3.returncode}"
            if r3.returncode == 0:
                objs = list(compare.objects(work_dir))
        _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)

    name = "RE-012-i3911-net-utils-maybe-block-in-place-wave3"
    pkt = ROOT / "research/work-items" / name
    out = WORK / "mbip" / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    dep_target = out / "cargo-deps"
    began = time.time()
    env = dict(os.environ, CARGO_TARGET_DIR=str(dep_target),
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="64", CARGO_NET_OFFLINE="true")
    r1 = subprocess.run(
        ["cargo", "+1.95.0", "build", "--manifest-path", str(pkt / "Cargo.toml"),
         "--offline", "--locked", "--release", f"-j{JOBS}"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    objs = []
    if r1.returncode != 0:
        note = f"cargo exit {r1.returncode}"
    else:
        deps_dir = dep_target / "release/deps"
        tokios = sorted(deps_dir.glob("libtokio-*.rlib"))
        note = "4 shapes ThinLTO ok"
        for cfg_name in ("shape_1232", "shape_1364", "shape_1368", "shape_1447"):
            sdir = out / cfg_name
            sdir.mkdir()
            common = [
                "--edition=2024", "-C", "opt-level=3", "-C", "codegen-units=4",
                "-C", "overflow-checks=yes", "-C", "save-temps",
                "--out-dir", str(sdir), "-L", f"dependency={deps_dir}",
            ]
            r2 = subprocess.run(
                ["rustc", "+1.95.0", "--crate-name", "blocking", "--crate-type", "rlib",
                 "--cfg", cfg_name, "--check-cfg", "cfg(shape_1232, shape_1364, shape_1368, shape_1447)",
                 *common, "-C", "embed-bitcode=yes", "-C", "relocation-model=pie",
                 "--extern", f"tokio={tokios[0]}", str(pkt / "lib.rs")],
                cwd=ROOT, env=env, capture_output=True, text=True,
            )
            r3 = subprocess.run(
                ["rustc", "+1.95.0", "--crate-name", "driver", *common, "-C", "lto=thin",
                 "--extern", f"blocking={sdir / 'libblocking.rlib'}", str(pkt / "driver.rs")],
                cwd=ROOT, env=env, capture_output=True, text=True,
            ) if r2.returncode == 0 else r2
            if r3.returncode != 0:
                note = f"{cfg_name} exit {r3.returncode}"
                break
            objs.extend(compare.objects(sdir))
    _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    name = "RE-012-node115-whole-transport-proof"
    pkt = ROOT / "research/work-items" / name
    d = ROOT / "research/work-items/RE-012-i3911-rwlock-maybe-block-in-place"
    out = WORK / "mbip" / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    dep_target = out / "cargo-deps"
    work_dir = out / "objs"
    work_dir.mkdir()
    began = time.time()
    env = dict(os.environ, CARGO_TARGET_DIR=str(dep_target),
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="64", CARGO_NET_OFFLINE="true")
    r1 = subprocess.run(
        ["cargo", "+1.95.0", "build", "--manifest-path", str(d / "Cargo.toml"),
         "--offline", "--locked", "--release", f"-j{JOBS}"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    objs = []
    if r1.returncode != 0:
        note = f"cargo exit {r1.returncode}"
    else:
        deps_dir = dep_target / "release/deps"
        tokios = sorted(deps_dir.glob("libtokio-*.rlib"))
        lib_lines = []
        for line in (d / "lib.rs").read_text().splitlines():
            if "pack5" in line:
                continue
            lib_lines.append(line)
            if "pub fn retain() {" in line:
                lib_lines.append("    black_box(owned as fn(_, _, _, _) -> _);")
        (work_dir / "lib.rs").write_text("\n".join(lib_lines) + "\n" + (pkt / "owned.rs").read_text())
        common = [
            "--edition=2024", "-C", "opt-level=3", "-C", "codegen-units=4",
            "-C", "overflow-checks=yes", "-C", "save-temps",
            "--out-dir", str(work_dir), "-L", f"dependency={deps_dir}",
        ]
        r2 = subprocess.run(
            ["rustc", "+1.95.0", "--crate-name", "blocking", "--crate-type", "rlib", *common,
             "-C", "embed-bitcode=yes", "-C", "relocation-model=pie",
             "--extern", f"tokio={tokios[0]}", str(work_dir / "lib.rs")],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        r3 = subprocess.run(
            ["rustc", "+1.95.0", "--crate-name", "driver", *common, "-C", "lto=thin",
             "--extern", f"blocking={work_dir / 'libblocking.rlib'}", str(d / "driver.rs")],
            cwd=ROOT, env=env, capture_output=True, text=True,
        ) if r2.returncode == 0 else r2
        note = "owned-lock ok" if r3.returncode == 0 else f"exit {r3.returncode}"
        if r3.returncode == 0:
            objs = list(compare.objects(work_dir))
    _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)


def run_special_packets(ledger, keep=False):
    name = "RE-012-i3911-wire-signature-bincode-encoders"
    pkt = ROOT / "research/work-items" / name
    out = WORK / "sp" / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    common = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes",
              "-C", "embed-bitcode=yes", "-A", "dead_code"]
    r1 = subprocess.run(
        ["rustc", "+1.95.0", *common, "-C", "relocation-model=pie", "-C", "codegen-units=1",
         "--crate-type=rlib", "--crate-name=wire_sig_lib", str(pkt / "wire_sig_lib.rs"),
         "--out-dir", str(out)],
        cwd=pkt, capture_output=True, text=True,
    )
    r2 = subprocess.run(
        ["rustc", "+1.95.0", *common, "--crate-type=bin", "--crate-name=link",
         "--extern", f"wire_sig_lib={out / 'libwire_sig_lib.rlib'}", "-L", f"dependency={out}",
         "-C", "lto=thin", "-C", "save-temps", "--emit=obj,link", str(pkt / "link.rs"),
         "--out-dir", str(out)],
        cwd=pkt, capture_output=True, text=True,
    ) if r1.returncode == 0 else r1
    note = "rustc ThinLTO ok" if r2.returncode == 0 else f"exit {r2.returncode}"
    objs = list(compare.objects(out)) if r2.returncode == 0 else []
    _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    name = "RE-005-i3907-tcp-greeting-writer"
    pkt = ROOT / "research/work-items" / name
    out = WORK / "sp" / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    began = time.time()
    sp = importlib.util.spec_from_file_location("tcp_greet_w", pkt / "verify.py")
    mod = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(mod)
    mod.build(out)
    objs = list(compare.objects(out))
    _ingest(ledger, f"research/work-items/{name}", objs, f"build() ok ({len(objs)} objs)", time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)

    name = "RE-012-i3911-lock-drop"
    pkt = ROOT / "research/work-items" / name
    out = WORK / "sp" / name
    shutil.rmtree(out, ignore_errors=True)
    began = time.time()
    sh_tmp = WORK / "sp" / f"{name}.sh"
    sh_tmp.parent.mkdir(parents=True, exist_ok=True)
    sh_txt = (pkt / "build.sh").read_text()
    sh_txt = sh_txt.replace("here=$(cd \"$(dirname \"$0\")\" && pwd)", f"here={pkt}")
    sh_txt = sh_txt.replace("RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'",
                            "RUSTFLAGS='-C save-temps -C link-arg=-Wl,--emit-relocs'")
    sh_tmp.write_text(sh_txt)
    r = subprocess.run(["bash", str(sh_tmp), str(out)], cwd=ROOT, capture_output=True, text=True)
    note = "build.sh+save-temps ok" if r.returncode == 0 else f"exit {r.returncode}"
    objs = list(compare.objects(out)) if out.exists() else []
    _ingest(ledger, f"research/work-items/{name}", objs, note, time.time() - began)
    if not keep:
        shutil.rmtree(out, ignore_errors=True)
        sh_tmp.unlink(missing_ok=True)


def run_cargo_harnesses(ledger, keep=False):
    for rel in CARGO_HARNESSES:
        d = ROOT / rel
        slug = rel.replace("/", "__")
        out = WORK / "cargo" / slug
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began = time.time()
        env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csave-temps", CARGO_BUILD_JOBS=JOBS)
        cmd = ["cargo", "+1.95.0", "build", "--manifest-path", str(d / "Cargo.toml"),
               "--release", "--offline", "--locked", f"-j{JOBS}"]
        r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
        tail = (r.stderr.strip().splitlines() or [""])[-1][:180]
        note = "cargo save-temps ok" if r.returncode == 0 else f"exit {r.returncode}: {tail}"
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
        transport = sweep.transport_starts()
        prior = committed_prior(target)
        owners = sweep.upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        if args.sweep:
            run_dec24_packets(ledger, args.keep)
            run_maybe_block_packets(ledger, args.keep)
            run_special_packets(ledger, args.keep)
            run_cargo_harnesses(ledger, args.keep)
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
