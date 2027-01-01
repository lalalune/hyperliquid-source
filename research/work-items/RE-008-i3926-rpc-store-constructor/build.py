"""Offline compiler inputs for the #115 RPC store and its failure paths."""
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT, WORK = HERE.parents[2], HERE.parent
ORIGINAL = WORK / "RE-008-node115-rpc-constructor"
HASH_SRC = ROOT / "src/node115-base/vendor/rustc-hash-2.1.1/src/lib.rs"
NET = ROOT / "src/net-utils"
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "--error-format=short"]
OPT = ["-Copt-level=3", "-Coverflow-checks=yes", "-Cpanic=unwind"]


def run(cmd, directory):
    subprocess.run(cmd, cwd=directory, check=True)


def one(libdir, name):
    lib, = libdir.glob(f"lib{name}-*.rlib")
    return lib


def libraries(cache):
    cache = cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_PROFILE_RELEASE_PANIC="unwind",
               CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true", CARGO_PROFILE_RELEASE_LTO="thin")
    subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline", "--release",
                    "--manifest-path", NET / "Cargo.toml", "--features", "channels",
                    "--target-dir", cache], cwd=ROOT, env=env, check=True)
    run(RUSTC + ["--crate-name=rustc_hash", "--crate-type=rlib", "-Copt-level=3",
                 "-Cembed-bitcode=yes", "--cfg", 'feature="std"', HASH_SRC], cache)
    deps = cache / "release/deps"
    return [
        f"-Ldependency={deps}", "--extern", f"tokio={one(deps, 'tokio')}",
        "--extern", f"node115_base={one(deps, 'node115_base')}",
        "--extern", f"rustc_hash={cache / 'librustc_hash.rlib'}",
        f"-Ldependency={cache}",
    ]


def locate(source, needle, line, column):
    """Place source text at a known caller coordinate, before compiling."""
    if source.count(needle) != 1:
        raise ValueError(f"not a unique source anchor: {needle}")
    head = source.split(needle)[0]
    pad = line - head.count("\n") - 1
    if pad < 0 or len(head.rsplit("\n", 1)[-1]) + 1 != column:
        raise ValueError(f"wrong call column or line for {needle}")
    return "\n" * pad + source


def stage(out):
    out.mkdir(parents=True, exist_ok=True)
    ctor = out / "node/src/consensus/rpc.rs"
    runtime = out / "base/src/lu.rs"
    ctor.parent.mkdir(parents=True)
    runtime.parent.mkdir(parents=True)
    source = locate((HERE / "rpc.rs").read_text(encoding="utf-8"), "tx(txconfig)", 101, 37)
    if locate(source, "block(config", 102, 50) != source:
        raise ValueError("second lock location")
    ctor.write_text(source, encoding="utf-8")
    runtime.write_text(locate((HERE / "lu.rs").read_text(encoding="utf-8"), "call_once(", 215, 36), encoding="utf-8")
    # Retain the exact upstream store, key, payload and Arc definitions.
    # Replace only the opaque tail and move the message into the shared crate.
    header, _ = (ORIGINAL / "up.rs").read_text(encoding="utf-8").split("pub struct Tail(")
    header = header.replace("    fn finish(t: &mut Tail);\n", "")
    (out / "up.rs").write_text(header + (HERE / "stores.rs").read_text(encoding="utf-8"), encoding="utf-8")
    shutil.copyfile(ORIGINAL / "alloc.rs", out / "alloc.rs")
    (out / "rpc.rs").write_text('''#![allow(dead_code)]
#![cfg_attr(test, allow(unused_unsafe))]
#[cfg(not(test))]
include!("alloc.rs");
include!("node/src/consensus/rpc.rs");
mod shared { include!("base/src/lu.rs"); }
#[cfg(test)]
mod checks;
#[cfg(test)]
use checks::{start_tx, start_block, apply};
''', encoding="utf-8")


def compile_rpc(out, deps, test=False):
    stage(out)
    cfg = ["--cfg", "test_values"] if test else []
    run(RUSTC + ["--crate-type=rlib", "-Copt-level=0", "-Cembed-bitcode=yes",
                 *cfg, *deps, "up.rs"], out)
    args = RUSTC + [*OPT, *deps, "--extern", "up=libup.rlib"]
    if test:
        shutil.copyfile(HERE / "checks.rs", out / "checks.rs")
        run(args + ["--test", "rpc.rs", "-o", "checks"], out)
        return
    run(args + ["--crate-type=cdylib", "-Ccodegen-units=8", "-Clto=thin",
                "-Cllvm-args=-threads=2", "-Csave-temps", "--emit=link",
                "rpc.rs"], out)

def compile_observer(out, deps):
    out.mkdir(parents=True)
    for file in (HERE / "inspect.rs", ORIGINAL / "alloc.rs",
                 ROOT / "src/node115-base/src/liner.rs"):
        shutil.copyfile(file, out / file.name)
    run(RUSTC + [*OPT, *deps, "--crate-type=cdylib", "-Ccodegen-units=2", "-Clto=thin",
                 "-Cllvm-args=-threads=2", "-Cllvm-args=-inline-threshold=280",
                 "-Cllvm-args=-inline-cold-callsite-threshold=75", "-Csave-temps",
                 "--emit=link", "inspect.rs"], out)


def baseline(out, deps):
    """Recreate the original object and both of its configuration controls."""
    out.mkdir(parents=True)
    for file in ("up.rs", "rpc.rs", "alloc.rs"):
        shutil.copyfile(ORIGINAL / file, out / file)
    run(RUSTC + ["--crate-type=rlib", "-Copt-level=0", "-Cembed-bitcode=yes", "up.rs"], out)
    for kind in ("base", "same_mode", "wrong_limit"):
        (out / kind).mkdir()
        variant = [] if kind == "base" else ["--cfg", kind]
        run(RUSTC + [*OPT, *deps, "--crate-type=cdylib", "--emit=obj", "-Ccodegen-units=4",
                     "-Clto=thin", "-Cllvm-args=-threads=2", "--extern", "up=libup.rlib",
                     "--out-dir", kind, *variant, "rpc.rs"], out)


def controls(out, deps):
    # Same source and original counterexamples. Keep controls outside the
    # measured link so no code is pulled into its codegen units.
    args = RUSTC + [*OPT, *deps, "--crate-type=cdylib", "--emit=obj", "-Ccodegen-units=8",
                    "-Clto=thin", "-Cllvm-args=-threads=2", "--extern", "up=libup.rlib"]
    for kind in ("same_mode", "wrong_limit"):
        (out / kind).mkdir()
        run(args + ["--cfg", kind, "--out-dir", kind, "rpc.rs"], out)


def compile_all(out, deps, test=True):
    baseline(out / "old", deps)
    compile_rpc(out / "rpc", deps)
    compile_observer(out / "observer", deps)
    if test:
        controls(out / "rpc", deps)
        compile_rpc(out / "test", deps, test=True)
        env = os.environ.copy()
        env.pop("RPC_TEST_PHASE", None)
        subprocess.run([out / "test/checks", "--nocapture"], cwd=out, env=env, check=True)
