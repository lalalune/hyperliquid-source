# SPDX-License-Identifier: MIT
"""Build only the slow ABCI receive probe with the existing vendored Tokio graph."""
import os
from pathlib import Path
import re
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i3927-node-runtime-dec24-wave15"
W = runpy.run_path(str(BASE / "verify.py"))
U = W["unwind_compare_115"]
PROBE = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
RULES = (("PollFn.*4poll17|ptr(61|74)drop.*Row|4chan15Rx.*4recv17", "alwaysinline"),
         ("4list11Tx.*4push17|4list11Rx.*3pop17", "noinline"))


def stage(tmp):
    original = BASE / "harness"
    (tmp / "src").mkdir(parents=True)
    for path in ("Cargo.lock", "src/jem_shim.rs"):
        (tmp / path).write_bytes((original / path).read_bytes())
    manifest = (original / "Cargo.toml").read_text()
    (tmp / "Cargo.toml").write_text(manifest.replace("../../../../src/net-utils",
                                                      str(W["ROOT"] / "src/net-utils")))
    (tmp / "src/main.rs").write_bytes((HERE / "driver.rs").read_bytes())


def compile_one(tmp, options):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0",
               CARGO_BUILD_JOBS="4", RUSTFLAGS=W["RUSTFLAGS"])
    target = tmp / "t"
    arch = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", tmp / "Cargo.toml", "--target", arch, "--target-dir", target,
                    "--", "-Ccodegen-units=1", *options], env=env, check=True)
    base = target / arch / "release" / W["CRATE"]
    deps = base.parent / "deps"
    crate = W["CRATE"].replace("-", "_")
    exe, = [p for p in deps.glob(crate + "-*") if "." not in p.name and p.samefile(base)]
    obj, = deps.glob(exe.name + "." + crate + "*.rcgu.o")
    return obj


def extract(path):
    obj = U.Object(path.read_bytes())
    fn, = [f for f in obj.functions() if "6driver17" in f[0][0]]
    U.require(fn[2] == 0 and len(obj.section(fn[1])) == fn[3], "driver extent")
    item = PROBE["function"](obj, fn)
    item["unwind"] = PROBE["unwind"](obj.frame(fn[1], fn[2]))
    return item


def rebuild(tmp):
    stage(tmp)
    path = compile_one(tmp, [])
    base = extract(path)
    ir = subprocess.check_output(["llvm-dis", "-o", "-", path.with_suffix(".no-opt.bc")], text=True)
    names = {s.split("@", 1)[1].split("(", 1)[0].strip('"')
             for s in ir.splitlines() if s.startswith("define ")}
    flags = ["-Cllvm-args=-unroll-peel-max-count=0"]
    for regex, attr in RULES:
        matches = sorted(n for n in names if re.search(regex, n))
        U.require(len(matches) == (4 if attr == "alwaysinline" else 3), "inline candidates")
        flags.extend(f"-Cllvm-args=-force-attribute={n}:{attr}" for n in matches)
    return dict(base=base, tuned=extract(compile_one(tmp, flags)), options=flags)
