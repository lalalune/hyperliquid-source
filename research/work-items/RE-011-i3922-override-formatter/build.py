"""Compile the vendored error with a small owner, without reading the node."""
import argparse
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VENDOR = ROOT / "src/node115-db/vendor/revm-bytecode-41.0.0/src/eip7702.rs"
SOURCE_HASH = "84f4e649d067db409b48e33e0458e4b82f81fa04512fe29260bb9948d8605bd2"


def build(out):
    source = VENDOR.read_bytes()
    if sha256(source).hexdigest() != SOURCE_HASH:
        raise ValueError("unexpected vendored source")
    # Exclude only the constants and primitives imports preceding the enum.
    types = source[source.index(b"/// EIP-7702 decode errors."):]
    out.mkdir(parents=True)
    worker = out / "worker.rs"
    worker.write_bytes(b"use core::fmt;\n" + types + b"\n" + (HERE / "worker.rs").read_bytes())
    for profile, flags in (
        ("local", ["--crate-type=lib", "-Ccodegen-units=1", "--emit=obj"]),
        ("thin", ["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=4", "-Csave-temps"]),
    ):
        directory = out / profile
        directory.mkdir()
        cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Cpanic=unwind",
               "-Coverflow-checks=yes", *flags, "../worker.rs"]
        print(profile, *cmd, flush=True)
        subprocess.run(cmd, cwd=directory, check=True)

    # Same owner and ThinLTO settings, now with the node's allocator crate.
    jem = out / "jemalloc"
    jem.mkdir()
    (jem / "worker.rs").write_bytes(worker.read_bytes() + b"""
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
""")
    manifest = """[package]
name = "override-probe"
version = "0.1.0"
edition = "2021"
[workspace]
[lib]
name = "worker"
path = "worker.rs"
crate-type = ["cdylib"]
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 4
overflow-checks = true
[dependencies]
tikv-jemallocator = "=0.6.0"
[patch.crates-io]
"""
    base = ROOT / "src/hl-node"
    patches = tomllib.loads((base / "Cargo.toml").read_text())["patch"]["crates-io"]
    for name in ("cc", "find-msvc-tools", "libc", "shlex", "tikv-jemallocator", "tikv-jemalloc-sys"):
        source = (base / patches[name]["path"]).resolve()
        if not source.is_relative_to(ROOT / "src"):
            raise ValueError(source)
        manifest += f"{name} = {{path = {json.dumps(str(source))}}}\n"
    (jem / "Cargo.toml").write_text(manifest)
    (jem / "Cargo.lock").write_bytes((HERE / "Cargo.lock").read_bytes())
    cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
           "--target-dir", "target", "--lib", "--", "-Csave-temps"]
    print("jemalloc", *cmd, flush=True)
    subprocess.run(cmd, cwd=jem, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    build(parser.parse_args().out)
