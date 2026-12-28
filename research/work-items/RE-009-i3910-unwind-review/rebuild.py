"""Rebuild isolated Linux Rust objects, without executing the target or probe executables."""
import argparse
import csv
import os
from pathlib import Path
import shutil
import subprocess
import sys

from scope import HERE, ROOT, require, sha

BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
TRIPLE = "x86_64-unknown-linux-gnu"
WI = Path("research/work-items")
CARGO = ["cargo", "+1.95.0"]
RUSTC = ["rustc", "+1.95.0"]
OPT = ["-Copt-level=3", "-Coverflow-checks=yes"]
FLAGS = "-C save-temps --cap-lints allow -C linker=/usr/bin/true"


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def stage(out, sources, jobs):
    roots = {}
    for revision, source in sources.items():
        root = roots[revision] = out / revision
        (root / WI).mkdir(parents=True)
        (root / "work").mkdir()
        (root / "src").symlink_to(source / "src")
        # Cargo may add an already vendored shlex 1.3.0 path to the older
        # dependency locks. Only independent, writable copies are used.
        names = {r["packet"].split("/")[0] for r in jobs.values() if r["revision"] == revision}
        for folder in (source / WI).iterdir():
            dst = root / WI / folder.name
            if folder.name in names and folder.name != HERE.name:
                shutil.copytree(folder, dst)
            else:
                dst.symlink_to(folder)
    return roots


def script_prefix(root, packet, name):
    """Use only the private source-preparation part of the original packet."""
    script = (packet / "build.sh").read_text(encoding="utf-8").split("export CARGO_TARGET_DIR=")[0]
    require("cargo +" not in script and "rustc +" not in script, "source preparation changed")
    if name == "poll2":
        # Keep the staging root consistent even with a symlinked vendor directory.
        script = script.replace("Path('src/node115-db/archive-block').resolve()",
                                "Path('src/node115-db/archive-block').absolute()")
        script = script.replace("(src/m[1]).resolve()", "Path(__import__('os').path.abspath(src/m[1]))")
        dest = "point-task"
    else:
        dest = "point-spawn"
    # The spawn script resolves its own dirname, so place this excerpt beside
    # the staged source and keep its path resolution unchanged.
    path = packet / "unwind-prepare.sh"
    path.write_text(script, encoding="utf-8")
    if not (root / "work" / (dest + "-unwind") / "probe" / "Cargo.toml").is_file():
        run(["bash", path, "unwind"], cwd=root)
    return root / "work" / (dest + "-unwind") / "probe"


def cargo_job(name, root, packet, out, env):
    args, mode, extra = [], "build", {}
    if name in ("poll2", "spawn"):
        packet = script_prefix(root, packet, name)
        args = ["--bin", "block-join", "--", "-C", "codegen-units=2"]
        mode = "rustc"
        if name == "spawn":
            args += ["-C", "save-temps", "-C", "link-arg=-Wl,--emit-relocs",
                     "-C", "llvm-args=-inline-cold-callsite-threshold=45", "-C", "symbol-mangling-version=v0"]
            extra = dict(CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", CARGO_PROFILE_RELEASE_LTO="thin",
                         CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true")
        else:
            args += ["-Copt-level=3"]
    elif name in ("ipconfig", "identity"):
        extra["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = "16"
    elif name == "properties8":
        args = ["--config", "profile.release.package.node115-rocksdb-checkpoint.codegen-units=8"]
    elif name == "upper":
        mode, args = "rustc", ["--bin", "snapshot-root", "--", "-Cllvm-args=-inline-threshold=300"]
    elif name == "words8":
        mode, args = "rustc", ["--bin", "restore-words", "--", "-Ccodegen-units=8"]
    elif name == "retries":
        mode, args = "rustc", ["--features", "exercise", "--bin", "checkpoint-retries"]
    elif name == "systems":
        mode, args = "rustc", ["--bin", "block-join"]
    elif name == "opensep2":
        mode, args = "rustc", ["--bin", "core-open", "--", "-Ccodegen-units=2"]
        (packet / "open-build.sh").chmod(0o755)
        extra = dict(OPEN_PROFILE="separate", RUSTC_WRAPPER=str(packet / "open-build.sh"))
    flags = ["--manifest-path", packet / "Cargo.toml"]
    opts = dict(env=dict(env, **extra), cwd=root)
    with (out / (name + ".log")).open("w") as log:
        opts.update(stdout=log, stderr=subprocess.STDOUT)
        lock = packet / "Cargo.lock"
        before = sha(lock.read_bytes())
        if name in ("index", "keys", "evmhub", "evm", "hubdep", "savep", "poll2", "spawn", "systems", "opensep2"):
            run(CARGO + ["metadata", "--offline", "--format-version", "1", "--filter-platform", TRIPLE] + flags,
                cwd=root, env=opts["env"], stdout=subprocess.DEVNULL, stderr=log)
        after = sha(lock.read_bytes())
        print("lock", name, before, after, flush=True)
        if name == "opensep2":
            # Force recompilation of the separately annotated open_raw wrapper
            # after earlier jobs used the ordinary rocksdb crate.
            run(CARGO + ["clean", "-p", "rocksdb", "--locked", "--offline", "--release",
                         "--target", TRIPLE] + flags, **opts)
        run(CARGO + [mode, "--release", "--locked", "--offline", "-j1", "--target", TRIPLE] + flags + args, **opts)
    return Path(env["CARGO_TARGET_DIR"]) / TRIPLE


def checkpoint(name, root, packet, out, dst, env):
    support = out / "batch-support"
    if not support.exists():
        opts = dict(env, RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix=" + str(root) + "/=./",
                    CARGO_TARGET_DIR=str(support))
        with (out / "batch.log").open("w") as log:
            run(CARGO + ["build", "--offline", "--locked", "--release", "-j1", "--manifest-path",
                         root / "src/node115-db/checkpoint-hash/Cargo.toml", "-p", "node115-abci", "-p", "rayon"],
                cwd=root, env=opts, stdout=log, stderr=subprocess.STDOUT)
    deps = support / "release/deps"
    shutil.copy(packet / "batch.rs", dst)
    shim = (root / WI / "RE-009-node115-abci-root-node-drop/probe.rs").read_text(encoding="utf-8")
    (dst / "allocator.rs").write_text(shim.split("use std::io")[0], encoding="utf-8")
    rustc = RUSTC + ["--edition=2021"] + OPT
    args = []
    cgu = 16
    if name == "rayon-contract":
        shutil.copy(packet / "record.rs", dst)
        run(rustc + ["--crate-type=rlib", "-Ccodegen-units=16", "record.rs", "-o", "librecord.rlib"],
            cwd=dst, env=env)
        args = ["--extern", "record=librecord.rlib"]
        cgu = 12
    for lib in ("rayon", "node115_abci"):
        file, = deps.glob("lib" + lib + "-*.rlib")
        args += ["--extern", lib + "=" + str(file)]
    run(rustc + ["--crate-type=staticlib", "-Clto=thin", f"-Ccodegen-units={cgu}", "--cfg", name.split("-")[1],
                 "-L", "dependency=" + str(deps)] + args + ["batch.rs", "-o", "libbatch.a"], cwd=dst, env=env)
    members = subprocess.check_output(["ar", "t", "libbatch.a"], text=True, cwd=dst).splitlines()
    selected = [m for m in members if m.startswith("libbatch.batch.") and m.endswith(".rcgu.o")]
    require(bool(selected), "no batch object")
    run(["ar", "x", "libbatch.a"] + selected, cwd=dst)


def special(name, root, packet, out, env, jem):
    dst = out / name
    if name == "slot":
        run(["bash", packet / "build.sh", dst], cwd=root, env=env)
        return dst
    if name == "rowrel":
        script = (packet / "build.sh").read_text(encoding="utf-8").replace("-j4", "-j1")
        with (out / "rowrel.log").open("w") as log:
            run(["bash", "-c", script, "_", os.path.relpath(dst, root)],
                cwd=root, env=dict(env, RUSTFLAGS=""), stdout=log, stderr=subprocess.STDOUT)
        return dst / "objects"
    dst.mkdir(exist_ok=True)
    if name in ("rayon-contract", "folds-account"):
        checkpoint(name, root, packet, out, dst, env)
        return dst
    rustc = RUSTC + ["--edition=2024"] + OPT
    stem = "key_builders" if name == "key_builders" else "drops"
    if name == "expecting":
        source = HERE / "visitor.rs"
        cgu, extra = 16, []
    elif name == "drops16":
        source = dst / "drops.rs"
        s = (packet / "drops.rs").read_text(encoding="utf-8")
        s = s.replace("extern crate jem_shim", "extern crate tikv_jemallocator")
        s = s.replace("jem_shim::JemShim", "tikv_jemallocator::Jemalloc")
        source.write_text(s, encoding="utf-8")
        cgu, extra = 16, ["-L", "dependency=" + str(jem.parent), "--extern", "tikv_jemallocator=" + str(jem)]
    else:
        lib = dst / "libjem_shim.rlib"
        run(rustc + ["--crate-type=rlib", "--crate-name=jem_shim", "-o", lib, packet / "jem_shim.rs"], env=env)
        source, cgu = packet / (stem + ".rs"), 1 if stem == "key_builders" else 2
        extra = ["--extern", "jem_shim=" + str(lib)]
    run(rustc + ["--target=" + TRIPLE, "-Clto=thin", "-Csave-temps", f"-Ccodegen-units={cgu}",
                 "-Clinker=/usr/bin/true", "--out-dir", dst] + extra + [source], env=env)
    return dst


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    out, base = args.out.resolve(), args.base.resolve()
    require(subprocess.check_output(["git", "-C", base, "rev-parse", "HEAD"], text=True).strip() == BASE,
            "wrong baseline checkout")
    require(out.is_relative_to(ROOT / "work"), "use a fresh directory under work")
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", RAYON_NUM_THREADS="1",
               RUSTUP_TOOLCHAIN="1.95.0", CARGO_TARGET_DIR=str(out / "target"),
               ROCKSDB_LIB_DIR="/usr/lib/x86_64-linux-gnu", RUSTFLAGS=FLAGS)
    run(RUSTC + ["-Vv"])
    with (HERE / "recipes.tsv").open() as handle:
        jobs = {r["name"]: r for r in csv.DictReader(handle, delimiter="\t")}
    sources = {"current": ROOT, "base": base}
    if args.resume:
        roots = {key: out / key for key in sources}
    else:
        out.mkdir(parents=True)
        roots = stage(out, sources, jobs)
    jem = None
    for name in ["tracker"] + [s for s in jobs if s != "tracker"]:
        row = jobs[name]
        root = roots[row["revision"]]
        packet = root / WI / row["packet"]
        dest = out / (name + ".jsonl")
        if not (args.resume and dest.is_file()):
            print("compiling", name, flush=True)
            if name in ("slot", "rowrel", "drops", "drops16", "key_builders", "expecting", "folds-account",
                        "rayon-contract"):
                folder = special(name, root, packet, out, env, jem)
            else:
                folder = cargo_job(name, root, packet, out, env)
            run([sys.executable, "-B", HERE / "capture.py", dest, folder], env=env)
            if folder == out / "target" / TRIPLE:
                for pattern in ("*.bc", "*.rcgu.o"):
                    for path in folder.rglob(pattern):
                        path.unlink()
        if name == "tracker":
            area = out / "target" / TRIPLE / "release"
            marker = out / "jemallocator.txt"
            if not marker.exists():
                jem, = (area / "deps").glob("libtikv_jemallocator-*.rlib")
                marker.write_text(jem.name, encoding="utf-8")
            jem = area / "deps" / marker.read_text(encoding="utf-8")
            if "JEMALLOC_OVERRIDE" not in env:
                lib, = (area / "build").glob("*/out/lib/libjemalloc_pic.a")
                env["JEMALLOC_OVERRIDE"] = str(lib)


if __name__ == "__main__":
    main()
