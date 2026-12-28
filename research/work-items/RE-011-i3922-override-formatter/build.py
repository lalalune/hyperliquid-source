"""Compile the vendored error with a small owner, without reading the node."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    build(parser.parse_args().out)
