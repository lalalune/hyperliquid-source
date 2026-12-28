"""Compile three callers and the single-variable comparisons in a fresh directory."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
OUT = Path(sys.argv[1]).resolve()
WI = ROOT / "research/work-items"
DEPS = OUT / "target/release/deps"
WRITER = OUT / "base/release/deps"
REVM = OUT / "revm"
RUSTC = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "-L", f"dependency={DEPS}"]
FOLD = ["-Cllvm-args=-simplifycfg-branch-fold-threshold=0"]


def run(cmd, **kwargs):
    subprocess.run(cmd, check=True, **kwargs)


def external(name, directory=DEPS, path=None):
    if name == "serde":
        path = Path((OUT / "serde").read_text(encoding="utf-8").strip())
    if path is None:
        path, = directory.glob(f"lib{name}-*.rlib")
    return ["--extern", f"{name}={path}"]


def objects(folder, unit, args):
    archive = f"lib{unit}.a"
    print("Compile", folder.name, flush=True)
    run(args + ["--crate-type", "staticlib", str(folder / f"{unit}.rs"), "-o", str(folder / archive)])
    names = subprocess.check_output(["ar", "t", archive], cwd=folder, text=True).splitlines()
    members = [x for x in names if x.startswith(f"lib{unit}.") and x.endswith("rcgu.o")]
    if not members:
        raise ValueError(archive)
    run(["ar", "x", archive, *members], cwd=folder)


def tests(folder, args, path):
    run(args + ["--test", str(path), "-o", str(folder / "tests")])
    run(["./tests", "--test-threads=1"], cwd=folder)


def frame(label, kind, single=False):
    out = OUT / label
    out.mkdir()
    shutil.copyfile(HERE / "frame.rs", out / "frame.rs")
    shutil.copyfile(WI / "RE-009-i3910-journal-reference/allocator.rs", out / "allocator.rs")
    for file in ("liner.rs", "record_writer.rs"):
        source = (ROOT / "src/node115-base/src" / file).read_text(encoding="utf-8")
        source = source.replace("    pub fn writer(", "    #[inline(never)]\n    pub fn writer(")
        source = source.replace("    stream: Liner,", "    pub(crate) stream: Liner,")
        source = source.replace("    gate: FlushGate,", "    pub(crate) gate: FlushGate,")
        (out / file).write_text(source, encoding="utf-8")
    args = RUSTC + ["--edition=2024", "-Ccodegen-units=16", "-Clto=thin", "--cfg", kind,
                    "-L", f"dependency={WRITER}"]
    for name in ("serde", "alloy_primitives", "serde_json"):
        args += external(name)
    args += external("lf", path=OUT / "liblf.rlib")
    for name in ("chrono", "anyhow", "node115_base"):
        args += external(name, WRITER)
    if single:
        args += ["--cfg", "single"]
    objects(out, "frame", args)
    if not single:
        tests(out, args, out / "frame.rs")


def revm():
    # Same valid-allocation guard as RE-009-i3910-journal-legacy. No REVM changes.
    REVM.mkdir()
    cache = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    packages = tomllib.loads((OUT / "probe/Cargo.lock").read_text(encoding="utf-8"))["package"]
    for name in ("bitvec-1.1.1", "revm-primitives-41.0.0", "revm-bytecode-41.0.0"):
        checksum, = [r["checksum"] for r in packages if r["name"] + "-" + r["version"] == name]
        archive, = cache.glob(f"*/{name}.crate")
        if sha256(archive.read_bytes()).hexdigest() != checksum:
            raise ValueError(archive.name)
        print(name, checksum, flush=True)
        with tarfile.open(archive) as tar:
            tar.extractall(REVM, filter="data")
    ops = REVM / "bitvec-1.1.1/src/vec/ops.rs"
    source = ops.read_text(encoding="utf-8")
    guard = "if self.bitspan != BitSpan::<Mut, T, O>::EMPTY {"
    if source.count(guard) != 1:
        raise ValueError("bitvec Drop changed")
    ops.write_text(source.replace(guard, "if self.capacity != 0 && " + guard[3:]), encoding="utf-8")

    def library(name, package, deps, opts=()):
        flags = RUSTC + ["--edition=2021", "--crate-type", "lib", "--crate-name", name, "-Clinker-plugin-lto",
                         "--cfg", 'feature="std"', "--cfg", 'feature="serde"', "-L", f"dependency={REVM}",
                         f"--remap-path-prefix={REVM}=/source/vendor", "--out-dir", str(REVM)]
        for dep in deps:
            flags += external(dep, path={"primitives": REVM / "librevm_primitives.rlib",
                                        "bitvec": REVM / "libbitvec.rlib"}.get(dep))
        run(flags + list(opts) + [str(REVM / package / "src/lib.rs")],
            env=dict(os.environ, CARGO_PKG_VERSION=package.split("-")[-1]))

    library("revm_primitives", "revm-primitives-41.0.0", ("serde", "once_cell", "alloy_primitives"))
    library("bitvec", "bitvec-1.1.1", ("serde", "tap", "funty", "radium", "wyz"),
            ("--cfg", 'feature="alloc"', "-A", "warnings"))
    library("revm_bytecode", "revm-bytecode-41.0.0", ("serde", "primitives", "bitvec"), ("-Ccodegen-units=2",))


def decoder(label, adapter_fold, host_fold, single=False):
    out = OUT / label
    out.mkdir()
    for name in ("adapter.rs", "decode.rs"):
        shutil.copyfile(HERE / name, out / name)
    args = RUSTC + ["--edition=2021", "-Ccodegen-units=8", "-L", f"dependency={REVM}"]
    args += external("rmp_serde") + external("serde") + external("tikv_jemallocator")
    args += external("revm_bytecode", path=REVM / "librevm_bytecode.rlib")
    flags = args + (FOLD if adapter_fold else []) + (["--cfg", "single"] if single else [])
    lib = out / "libadapter.rlib"
    run(flags + ["--crate-type", "rlib", "-Clinker-plugin-lto", str(out / "adapter.rs"), "-o", str(lib)])
    link = args + (FOLD if host_fold else []) + ["-Clto=thin"] + external("adapter", path=lib)
    objects(out, "decode", link)
    if label == "decode":
        tests(out, flags + ["-Clto=thin"], out / "adapter.rs")
        tests(REVM, args + FOLD + ["-Clto=thin"], WI / "RE-009-i3910-journal-legacy/cases.rs")


def main():
    frame("slot", "slot")
    frame("account", "account")
    frame("compact-only", "account", single=True)
    revm()
    decoder("decode", False, True)
    decoder("single", False, True, single=True)
    decoder("default", False, False)
    decoder("both", True, True)


if __name__ == "__main__":
    main()
