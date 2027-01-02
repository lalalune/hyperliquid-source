"""Rebuild Rust TLS layout probes with local Cargo cache, no captured inputs."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from replay import HERE, digest, dump, require
from rebuild import R, ARCH, RUST
from objects import load

DIRECT = [
    ("arc-swap", "1.7.1", "2018", "69f7f8c3906b62b754cd5326047894316021dcfe5a194c8ea52bdd94934a3457"),
    ("foldhash", "0.2.0", "2021", "77ce24cb58228fbb8aa041425bb1050850ac19177686ea6e0f41a70416f56fdb"),
    ("log-mdc", "0.1.0", "2015", "a94d21414c1f4a51209ad204c1776a3d0765002c76c6abcb602a6f09f1e881c7"),
]
LOCKS = [
    ("RE-002-i3929-tokio-rayon-crossbeam-wave2-census/harness", ["rayon-core", "crossbeam-epoch"]),
    ("RE-002-i3929-h2-tracing-log-census/harness", ["tokio"]),
    ("RE-002-node115-rand-link/probe", ["rand"]),
    ("RE-002-i3929-chrono-delayedformat-census/harness", ["chrono"]),
    ("RE-002-i3929-h2-tracing-log-census/harness", ["hyper"]),
    ("RE-008-node115-log4rs-tid-init/harness", ["thread-id"]),
]


def build(out, cache):
    out.mkdir(parents=True, exist_ok=True)
    for name, packages in LOCKS:
        subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", R/name/"Cargo.toml",
                        "--locked", "--offline", "--release", "--target", ARCH, "--config",
                        "profile.release.lto=false", *[x for p in packages for x in ("-p", p)]],
                       env=dict(os.environ, CARGO_TARGET_DIR=str(out/"build"), CARGO_BUILD_JOBS="1"), check=True)

    def rust(name, edition, src, *flags):
        subprocess.run([*RUST, "--edition="+edition, "--crate-type=lib", "--crate-name="+name.replace("-", "_"),
                        "-Copt-level=3", "-Coverflow-checks=on", "-Crelocation-model=pie", "-Ccodegen-units=1",
                        "--emit=obj", src, *flags, "-o", out/(name+".o")], check=True)
    for name, version, edition, expected in DIRECT:
        base = name+"-"+version
        path = cache/(base+".crate")
        require(digest(path.read_bytes()) == expected, "archive hash: " + base)
        with tarfile.open(path) as t:
            t.extractall(out, filter="data")
        rust(name, edition, out/base/"src/lib.rs", "--cfg", 'feature="std"')
    rust("depth", "2024", R/"RE-009-node115-abci-execution-edges/depth.rs")
    rust("flag", "2024", R/"RE-002-node115-abci-apply-flag-key/key.rs")
    # A layout probe only, using the same type and initializer as log4rs 1.3.0.
    lib = out/"build"/ARCH/"release/deps"
    thread, = sorted(lib.glob("libthread_id-*.rlib"))
    (out/"tid.rs").write_text("thread_local!(pub static TID: usize = thread_id::get());\n")
    rust("tid", "2021", out/"tid.rs", "--extern", "thread_id="+str(thread), "-L", "dependency="+str(lib))


def extract(out):
    system = Path(subprocess.check_output([*RUST, "--print", "target-libdir"], text=True).strip())
    lib = out/"build"/ARCH/"release/deps"
    paths = [out/(n+".o") for n in ("arc-swap","depth","flag","foldhash","tid","log-mdc")]
    for name in ("chrono", "crossbeam_epoch", "hyper", "parking_lot_core", "rand", "rayon_core", "tokio", "std"):
        path, = sorted((system if name=="std" else lib).glob("lib"+name+"-*.rlib"))
        paths.append(path)
    rows = []
    for obj in load(paths):
        for symbol, typ, _, section, value, size in obj.syms:
            if typ != 6 or not section or not size:
                continue
            label, kind, flags, _, extent, _, align = obj.secs[section]
            if not label.startswith(".tbss.") or "5local7CURRENT" in symbol:
                continue
            require(size == extent and not value and flags == 0x403 and kind == 8
                    and not obj.rela(section), "non-isolated TLS")
            rows.append(dict(member=obj.name, symbol=symbol, size=size, align=align))
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--build", type=Path, help="offline archive cache, build in fresh OUT first")
    parser.add_argument("--write", action="store_true")
    a = parser.parse_args()
    if a.build:
        build(a.out.resolve(), a.build)
    table = extract(a.out)
    path = HERE/"tbss-inputs.json"
    if a.write:
        path.write_bytes(dump(table))
    require(path.read_bytes() == dump(table), "changed TLS symbols or layout")
    print("Rust TLS extents:", len(table), "symbols,", sum(r["size"] for r in table), "bytes")
