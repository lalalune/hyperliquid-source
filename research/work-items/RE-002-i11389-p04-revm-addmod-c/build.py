"""Issue 11389. Compile the public revm-interpreter 41.0.0 instruction table (ruint 1.20.0) for the ADDMOD comparison.

python3 build.py OUT  builds the probe library of RE-002-node115-tokio-revm-signed-ops (pinned manifest,
lockfile and ruint archive) and emits the boxed-host table of RE-002-node115-tokio-revm-control-raw at
16 codegen units into OUT/boxed/*.o.
"""
from hashlib import sha256
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
PROBE = ITEMS / "RE-002-node115-tokio-revm-signed-ops"
TABLE = ITEMS / "RE-002-node115-tokio-revm-control-raw/table.rs"
CRATE = ITEMS / "RE-002-node115-ruint-div-link/ruint-1.20.0.crate"
PINS = {
    PROBE / "probe.toml": "e474dcc9b0dcee94b82167bd5ffa4eeb45ea02409246660e7f698a6553fbb6e8",
    PROBE / "probe.lock": "f299e9f73ccadf6ce2bb514dcba27c183f9c934e6f8c12120ed8997dbf1ef918",
    PROBE / "table.rs": "8cce7c361549ba21bd41454f6d024283022854de63176de1a9cf5be9a1d0a2c0",
    TABLE: "d4c6aafca6f72ad9bb228646847f11cb86040c2e95a6543ab0811be17dcd5c4c",
    CRATE: "f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970",
}
HOST, UNITS = "boxed", 16


def pinned(path):
    data = path.read_bytes()
    if sha256(data).hexdigest() != PINS[path]:
        raise ValueError("input digest changed: %s" % path)
    return data


def main(out):
    out = Path(out).resolve()
    if subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() != "rustc 1.95.0 (59807616e 2026-04-14)":
        raise ValueError("rustc 1.95.0 required")
    root = out / "probe"
    root.mkdir(parents=True)
    for name, path in (("Cargo.toml", PROBE / "probe.toml"), ("Cargo.lock", PROBE / "probe.lock"), ("table.rs", PROBE / "table.rs")):
        (root / name).write_bytes(pinned(path))
    with tarfile.open(fileobj=io.BytesIO(pinned(CRATE)), mode="r:gz") as archive:
        archive.extractall(root, filter="data")
    env = dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), RUSTFLAGS="--remap-path-prefix=%s=build" % root)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--lib"], cwd=root, env=env, check=True)
    deps = root / "target/release/deps"
    rlib, = sorted(deps.glob("librevm_interpreter-*.rlib"))
    pinned(TABLE)
    dest = out / HOST
    dest.mkdir()
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--emit=obj", "-Copt-level=3",
                    "-Coverflow-checks=yes", "-Ccodegen-units=%d" % UNITS, "-L", "dependency=%s" % deps,
                    "--extern", "revm_interpreter=%s" % rlib, "--cfg", HOST, str(TABLE), "--out-dir", str(dest)], check=True)
    print("built", dest)


if __name__ == "__main__":
    main(sys.argv[1])
