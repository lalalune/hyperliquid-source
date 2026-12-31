"""Rebuild the #115 channel drop probes and run the local queue tests."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import verify_channels as check

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VENDOR = ROOT / "src/net-utils/vendor"
ALLOC = HERE.parent / "RE-001-node115-foundation-occurrences/Cargo.toml"
TYPES = HERE.parent / "RE-008-node115-consensus-identity-batch-17/source/messages.rs"


def rust(*args):
    subprocess.run(["rustc", "+1.95.0", *args], cwd=ROOT, check=True)


def libraries(folder):
    # These are the sync-only dependencies of the original ArcInner probe.
    common = ["-Copt-level=3", "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "--crate-type=rlib",
              "--out-dir", folder]
    rust("--edition=2018", "--crate-name=pin_project_lite", *common,
         VENDOR / "pin-project-lite-0.2.19/src/lib.rs")
    rust("--edition=2021", "--crate-name=tokio", *common, "-Ccodegen-units=64", "--cap-lints=allow",
         "--extern", f"pin_project_lite={folder}/libpin_project_lite.rlib", "--cfg", 'feature="sync"',
         VENDOR / "tokio-1.53.1/src/lib.rs")
    flags = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin",
             "-Cllvm-args=-threads=1", f"-Ldependency={folder}", "--extern",
             f"tokio={folder}/libtokio.rlib", "--cap-lints=allow"]
    rust(*flags, "-Ccodegen-units=2", "--crate-type=rlib", "--crate-name=messages",
         "--out-dir", folder, TYPES)
    return flags


def build(folder, deps, tests, units):
    folder.mkdir()
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = libraries(folder)
    rust(*flags, f"-Ldependency={deps}", "--extern", f"tikv_jemallocator={alloc}",
         "--extern", f"messages={folder}/libmessages.rlib", "-Crelocation-model=pie",
         f"-Ccodegen-units={units}", "-Csave-temps", "--crate-name=channel",
         "--out-dir", folder, *(["--test"] if tests else []), HERE / "channel.rs")
    if tests:
        subprocess.run([folder / "channel", "--test-threads=1"], cwd=folder, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    rust("-Vv")
    check.image()
    print("#115", check.q.SHA)
    check.q.callers()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as name:
        tmp = Path(name)
        allocator = tmp / "allocator"
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "-j2", "--manifest-path", ALLOC, "--target-dir", allocator],
                       check=True, cwd=ROOT)
        deps = allocator / "release/deps"
        build(tmp/"test", deps, True, 1)
        body, doc = check.inspect(tmp/"test")
        build(tmp/"retained", deps, False, 1)
        check.require(check.inspect(tmp/"retained") == (body, doc), "repeat mismatch")
        print("test and retained code, fields, frames and bounds agree")
        build(tmp/"split", deps, False, 16)
        negative, controls = check.controls(tmp/"split")
        doc["controls"] = controls
    files = {"bodies.bin": body, "split.bin": negative,
             "records.json": (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()}
    for filename, data in files.items():
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        check.require(path.read_bytes() == data, filename+" drift")
        print(check.digest(data), len(data), filename)


if __name__ == "__main__":
    main()
