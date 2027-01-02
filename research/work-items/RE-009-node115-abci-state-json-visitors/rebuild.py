"""Compile and test only the independent Rust probes. Never run the node."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
HARNESS = Path("research/work-items/RE-015-node115-constants-crate-identity/harness")
RUSTC = ["rustc", "+1.95.0"]
FLAGS = ["-Coverflow-checks=yes", "-Csymbol-mangling-version=v0"]
COMMON = [*FLAGS, "--edition=2021", "-Cllvm-args=-threads=1"]


def dependencies(root):
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j1",
                    "--manifest-path", HARNESS / "Cargo.toml", "--target-dir", root,
                    "-p", "serde", "-p", "serde_json", "-p", "tikv-jemallocator"],
                   env=dict(os.environ, RUSTFLAGS=" ".join(FLAGS)), check=True)
    libs = root / "release/deps"
    args = ["-L", f"dependency={libs}"]
    for name in ("serde", "serde_json", "tikv_jemallocator"):
        lib, = sorted(libs.glob(f"lib{name}-*.rlib"))
        args.extend(["--extern", f"{name}={lib}"])
    return args


def compile_probe(out, deps, weighted, io, tests=False):
    out.mkdir()
    for f in ("exchange.rs", "reader.rs"):
        shutil.copyfile(HERE / f, out / f)
    subprocess.run([*RUSTC, "exchange.rs", "--crate-name=boxprobe", "--crate-type=rlib",
                    "-Cembed-bitcode=yes", "-Ccodegen-units=1", "-O", *COMMON, *deps,
                    *(["-Cllvm-args=-likely-branch-weight=1400"] if weighted else [])],
                   cwd=out, check=True)
    reader = [*RUSTC, "reader.rs", "--crate-name=readprobe", *COMMON, *deps,
              "--extern", f"boxprobe={out}/libboxprobe.rlib", *(["--cfg", "io_context"] if io else [])]
    subprocess.run([*reader, "--crate-type=bin", "--emit=link", "-O", "-Ccodegen-units=16",
                    "-Clto=thin", "-Csave-temps"], cwd=out, check=True)
    if tests:
        for opt in ("0", "3"):
            subprocess.run([*reader, "--test", f"-Copt-level={opt}", "-o", "reader_tests"],
                           cwd=out, check=True)
            run = subprocess.run(["./reader_tests", "--test-threads=1"], cwd=out, check=True,
                                 text=True, stdout=subprocess.PIPE)
            if "3 passed; 0 failed" not in run.stdout:
                raise ValueError(run.stdout)
            print("tests", out.name, "opt", opt, "3 passed")


def main():
    import verify
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path, help="scratch Cargo target for the pinned dependencies")
    parser.add_argument("--write", action="store_true", help="regenerate packet files and two new shards")
    args = parser.parse_args()
    rust = subprocess.check_output([*RUSTC, "-vV"], text=True)
    if "host: x86_64-unknown-linux-gnu" not in rust or "release: 1.95.0" not in rust:
        raise ValueError("Linux x86-64 rustc 1.95.0 required")
    print(rust.strip())
    deps = dependencies(args.directory.resolve())
    target = verify.Target()
    builds = []
    for attempt in range(2):
        with tempfile.TemporaryDirectory(dir=args.directory.resolve()) as tmp:
            out = Path(tmp)
            compile_probe(out / "short", deps, True, False, tests=not attempt)
            compile_probe(out / "long", deps, False, True)
            compile_probe(out / "control", deps, False, False)
            builds.append(verify.extract(target, out))
            print("independent build", attempt + 1, "passed")
    if builds[0] != builds[1]:
        raise ValueError("non-reproducible rustc objects")
    verify.check(target, *builds[0], write=args.write)


if __name__ == "__main__":
    main()
