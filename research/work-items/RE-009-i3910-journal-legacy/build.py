#!/usr/bin/env python3
"""Build four source/configuration controls in scratch space, with no node input."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
PRIOR = Path("research/work-items/RE-002-node115-tokio-revm-legacy-probe")
WORK, DEPS = (Path(x).resolve() for x in sys.argv[1:])
CACHE = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
ARCHIVES = {
    "revm-primitives-41.0.0": "66f39151a31afe93d97f7ac894dd9dcc989368d5ccba19ce079bfc1d73b77452",
    "revm-bytecode-41.0.0": "e33493cf6d996e9242db4f2002caef48ec9aa8c4f3fff3b18aed10ef3942eec7",
    "bitvec-1.1.1": "ddcec3d12c579d40898fe0a9a358a803c23e9c52ca3c425707f81c9436211837",
}
BASE = [
    "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
    "-L", f"dependency={DEPS}", "-L", f"dependency={WORK}", "--out-dir", str(WORK),
]
LIB = BASE + [f"--remap-path-prefix={WORK}=crates", "--cfg", 'feature="std"',
              "--cfg", 'feature="serde"', "-Clinker-plugin-lto", "--crate-type", "lib"]


def run(cmd, **env):
    subprocess.run(cmd, env=dict(os.environ, **env), check=True)


def external(*names):
    args = []
    for name in names:
        lib, = DEPS.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    return args


def main():
    for name, expected in ARCHIVES.items():
        archive, = CACHE.glob("*/" + name + ".crate")
        if sha256(archive.read_bytes()).hexdigest() != expected:
            raise ValueError(archive.name)
        print(archive.name, expected, flush=True)
        with tarfile.open(archive) as tar:
            tar.extractall(WORK, filter="data")

    linker = WORK / "capture.py"
    shutil.copyfile(HERE / "capture.py", linker)
    linker.chmod(0o700)
    run(LIB + ["--crate-name", "revm_primitives"] + external("serde", "once_cell", "alloy_primitives")
        + [str(WORK / "revm-primitives-41.0.0/src/lib.rs")])

    api = WORK / "bitvec-1.1.1/src/vec/ops.rs"
    source = api.read_text(encoding="utf-8")
    guard = "if self.bitspan != BitSpan::<Mut, T, O>::EMPTY {"
    if source.count(guard) != 1:
        raise ValueError("bitvec Drop implementation changed")
    for adapted in (False, True):
        if adapted:
            api.write_text(source.replace(guard, "if self.capacity != 0 && " + guard[3:]), encoding="utf-8")
        run(LIB + ["--crate-name", "bitvec", "--cfg", 'feature="alloc"', "-A", "warnings"]
            + external("serde", "tap", "funty", "radium", "wyz")
            + [str(WORK / "bitvec-1.1.1/src/lib.rs")], CARGO_PKG_VERSION="1.1.1")
        run(LIB + ["--crate-name", "revm_bytecode", "-Ccodegen-units=2"]
            + external("serde") + ["--extern", f"primitives={WORK}/librevm_primitives.rlib",
                                    "--extern", f"bitvec={WORK}/libbitvec.rlib",
                                    str(WORK / "revm-bytecode-41.0.0/src/lib.rs")])

        for threshold in (False, True):
            label = ("guard" if adapted else "original") + ("-threshold" if threshold else "")
            opts = ["-Cllvm-args=-simplifycfg-branch-fold-threshold=0"] if threshold else []
            print(label, flush=True)
            run(BASE + ["--crate-name", "legacy", "-Clto=thin", f"-Clinker={linker}",
                        "--extern", f"revm_bytecode={WORK}/librevm_bytecode.rlib"]
                + external("tikv_jemallocator") + opts + [str(PRIOR / "probe.rs")],
                OBJECTS=str(WORK / label))
        # Only our separately compiled synthetic tests are run.
        run(BASE + ["--test", "-Clto=thin", "--extern",
                    f"revm_bytecode={WORK}/librevm_bytecode.rlib"]
            + opts + [str(HERE / "cases.rs")])
        run([str(WORK / "cases"), "--test-threads=1"])


if __name__ == "__main__":
    main()
