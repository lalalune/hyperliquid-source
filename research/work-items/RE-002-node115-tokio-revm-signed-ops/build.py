"""RE-002 #3929. Build REVM dispatch tables with pinned public ruint and two controls."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
CONTROL = ITEMS/"RE-002-node115-tokio-revm-control-raw"
CRATE = ITEMS/"RE-002-node115-ruint-div-link/ruint-1.20.0.crate"
SHA = "f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970"
TABLE = CONTROL/"table.rs"


def pinned(path, expected):
    content = path.read_bytes()
    assert sha256(content).hexdigest() == expected, path
    return content


def emit(out, host, units, rlib):
    deps = rlib.parent
    flags = ["-L", f"dependency={deps}"]
    if deps.parents[1].name == "x86_64-unknown-linux-gnu":
        flags.extend(["-L", f"dependency={deps.parents[2]/'release/deps'}"])
    dest = out/host
    dest.mkdir()
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--emit=obj",
                    "-Copt-level=3", "-Coverflow-checks=yes", f"-Ccodegen-units={units}", *flags,
                    "--extern", f"revm_interpreter={rlib}", "--cfg", host, TABLE,
                    "--out-dir", dest], check=True)
    objs = sorted(dest.glob("*.o"))
    assert len(objs) == units
    if units == 1:
        shutil.copyfile(objs[0], out/f"{host}.o")
    else:
        subprocess.run(["ld", "-r", *objs, "-o", out/f"{host}.o"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--archive", type=Path, default=CRATE)
    parser.add_argument("--early", type=Path, required=True)
    parser.add_argument("--late", type=Path, required=True)
    args = parser.parse_args()
    assert subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == "rustc 1.95.0 (59807616e 2026-04-14)"
    pinned(TABLE, "d4c6aafca6f72ad9bb228646847f11cb86040c2e95a6543ab0811be17dcd5c4c")
    out = args.target_dir.resolve()
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        root = Path(temp)
        for name, file, check in (
                ("Cargo.toml", "probe.toml", "e474dcc9b0dcee94b82167bd5ffa4eeb45ea02409246660e7f698a6553fbb6e8"),
                ("Cargo.lock", "probe.lock", "f299e9f73ccadf6ce2bb514dcba27c183f9c934e6f8c12120ed8997dbf1ef918"),
                ("table.rs", "table.rs", "8cce7c361549ba21bd41454f6d024283022854de63176de1a9cf5be9a1d0a2c0")):
            (root/name).write_bytes(pinned(HERE/file, check))
        with tarfile.open(fileobj=io.BytesIO(pinned(args.archive, SHA)), mode="r:gz") as arc:
            arc.extractall(root, filter="data")
        env = dict(os.environ, CARGO_TARGET_DIR=str(root/"target"),
                   RUSTFLAGS=f"--remap-path-prefix={root}=build")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                        "--lib", "-j2"], cwd=root, env=env, check=True)
        deps = root/"target/release/deps"
        primary, = deps.glob("librevm_interpreter-*.rlib")
        libs = {}
        for ver, lib in [("1.18.0", args.early.resolve()), ("1.20.0", primary), ("1.21.1", args.late.resolve())]:
            assert b"revm-interpreter-41.0.0/" in lib.with_name(lib.name[3:-5]+".d").read_bytes()
            if ver != "1.20.0":
                hints = list(lib.parent.glob("ruint-*.d"))
                assert hints and all(f"ruint-{ver}/".encode() in path.read_bytes() for path in hints)
            libs[ver] = dict(rlib=lib.name, sha256=sha256(lib.read_bytes()).hexdigest())
            if ver == "1.20.0":
                for host in ("owned", "borrowed", "boxed"):
                    emit(out, host, 1 if host == "owned" else 16, lib)
            else:
                alt = out/ver
                alt.mkdir()
                emit(alt, "owned", 1, lib)
        (out/"inputs.json").write_text(json.dumps(libs, sort_keys=True, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
