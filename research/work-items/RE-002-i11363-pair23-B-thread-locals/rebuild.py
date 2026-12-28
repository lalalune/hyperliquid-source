"""Extract TLS input sections from offline builds, without reading the node."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile

R = Path("research/work-items")
sys.path.insert(0, str(R / "RE-002-node115-data-objects"))
from objects import load

HERE = Path(__file__).resolve().parent
ARCH = "x86_64-unknown-linux-gnu"
RUST = ["rustc", "+1.95.0", "--target", ARCH]
BASE = R / "RE-001-node115-held-identity/source.rs"
TS = R / "RE-001-i11363-w16-jemalloc-tls-initializer/tsd.o"
PACKAGES = {
    "tokio": R / "RE-002-i3929-h2-tracing-log-census/harness",
    "tracing-core": R / "RE-002-node115-tracing-subscriber-link/probe",
}
ROCKS = "librocksdb-sys-0.11.0+8.1.1"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def compile_perf(out, archive):
    # The public enum, namespace selection and initializer require no C++ library.
    # Pull just those unchanged declarations from the licensed source archive.
    if sha(archive.read_bytes()) != "d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e":
        raise ValueError("RocksDB source changed")
    with tarfile.open(archive) as t:
        def read(name):
            return t.extractfile(ROCKS + "/rocksdb/" + name).read().decode()
        cc = read("monitoring/perf_level.cc")
        h = read("include/rocksdb/perf_level.h")
        ns = read("include/rocksdb/rocksdb_namespace.h")
    (out / "rocksdb").mkdir()
    (out / "rocksdb/rocksdb_namespace.h").write_text(ns, encoding="utf-8")
    enum = h[h.index("namespace ROCKSDB_NAMESPACE {"):h.index("void SetPerfLevel(")]
    init = cc[cc.index("thread_local PerfLevel"):cc.index("void SetPerfLevel(")]
    (out / "perf.cc").write_text('#include "rocksdb/rocksdb_namespace.h"\n' + enum + init + '}\n', encoding="utf-8")
    subprocess.run(["clang++", "--target=" + ARCH, "-std=c++17", "-fPIC", "-O3", "-fdata-sections",
                    "-I", out, "-c", out/"perf.cc", "-o", out/"perf.o"], check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("rocks_crate", type=Path)
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True)
    compile_perf(out, args.rocks_crate)
    subprocess.run([*RUST, "--edition=2024", "--crate-type=lib", "--crate-name=identity", "-Copt-level=3",
                    "-Coverflow-checks=on", "-Crelocation-model=pie", "-Ccodegen-units=1",
                    "--emit=obj", BASE, "-o", out/"held.o"], check=True)
    lib = Path(subprocess.check_output([*RUST, "--print", "target-libdir"], text=True).strip())
    std, = lib.glob("libstd-*.rlib")
    inputs = {"held": out/"held.o", "std": std, "rocksdb": out/"perf.o", "jemalloc": TS}
    for package, d in PACKAGES.items():
        subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", d/"Cargo.toml", "--offline",
                        "--locked", "--release", "--target", ARCH, "--config", "profile.release.lto=false",
                        "-p", package], check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(out/"build"), CARGO_BUILD_JOBS="1"))
        obj, = (out/"build"/ARCH/"release/deps").glob("lib" + package.replace("-", "_") + "-*.rlib")
        inputs[package.split("-")[0]] = obj
    for name, path in inputs.items():
        obj, = [o for o in load([path]) if any(s[0].startswith(".tdata.") for s in o.secs)]
        if any(obj.rela(i) for i, s in enumerate(obj.secs) if s[0].startswith(".tdata.")):
            raise ValueError("Unexpected initializer fixup")
        (out / "member.o").write_bytes(obj.data)
        dst = out / (name + ".rel")
        subprocess.run(["objcopy", "--only-section=.tdata.*", out/"member.o", dst], check=True)
        print(name, obj.name, sha(obj.data), sha(dst.read_bytes()))
        expected = (HERE/"inputs"/dst.name).read_bytes()
        if dst.read_bytes() != expected:
            raise ValueError("Extracted input differs: " + name)


if __name__ == "__main__":
    main()
