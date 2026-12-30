"""RE-007 #3920. Build the reserve probe and its order control outside the checkout."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent


def build(dest):
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as node:
        if hashlib.file_digest(node, "sha256").hexdigest() != (
                "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
            raise ValueError("wrong node #115")
    dest.mkdir(parents=True)
    work = dest / "probe"
    work.mkdir()
    for filename in ("Cargo.lock", "oracle.rs"):
        shutil.copyfile(HERE / filename, work / filename)
    manifest = (HERE / "Cargo.toml").read_text(encoding="utf-8").replace("../../../src/", str(ROOT) + "/src/")
    (work / "Cargo.toml").write_text(manifest, encoding="utf-8")
    env = dict(os.environ, CARGO_HOME=str(dest / "empty"), CARGO_NET_OFFLINE="true",
               CARGO_TARGET_DIR=str(dest), CARGO_ENCODED_RUSTFLAGS="\x1f".join([
                   "-Csave-temps", "-Csymbol-mangling-version=v0", f"-Clink-arg=-Wl,-Map={dest}/map"]))
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j1"]
    source = (HERE / "gate.rs").read_text(encoding="utf-8")
    line = "    let used = row.used;\n"
    if source.count(line) != 1 or source.count("    let eligible = ") != 1:
        raise ValueError("unknown gate shape")
    control = source.replace(line, "").replace("    let eligible = ", line + "    let eligible = ")
    for is_control, code in ((True, control), (False, source)):
        (work / "gate.rs").write_text(code, encoding="utf-8")
        subprocess.run(cmd, env=env, cwd=work, check=True)
        if is_control:
            rows = (dest / "map").read_text(encoding="utf-8").splitlines()
            row, = [x for x in rows if ":(.text." in x and "13check_reserve" in x]
            member = Path(row.split(None, 4)[4].split(":(")[0])
            shutil.copyfile(member, dest / "control.o")
            shutil.copy(dest / "release/reserve_gate", dest / "control")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve())
