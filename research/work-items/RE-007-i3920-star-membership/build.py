"""Rebuild the registered #115 DEX switch with the observed caller envelope and an off-by-one control."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
CRATE = ROOT / "src/node115-dex-registry-user-switch"
EXE = "dex-registry-user-switch"


def replace(s, old, new):
    if s.count(old) != 1:
        raise ValueError(f"input drift at {old!r}")
    return s.replace(old, new)


def build(dest):
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as node:
        if hashlib.file_digest(node, "sha256").hexdigest() != (
                "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
            raise ValueError("wrong node #115")
    dest.mkdir(parents=True)
    work = dest / "probe"
    shutil.copytree(CRATE, work, ignore=shutil.ignore_patterns("target", ".git"))
    manifest = (work / "Cargo.toml").read_text(encoding="utf-8").replace('path = "../', f'path = "{CRATE.parent}/')
    manifest = replace(manifest, 'tikv-jemallocator = "=0.6.0"',
                       'tikv-jemallocator = { version = "=0.6.0", features = ["stats", "profiling"] }')
    (work / "Cargo.toml").write_text(manifest, encoding="utf-8")
    original = (work / "src/main.rs").read_text(encoding="utf-8")
    # The existing body projection ends at +0x428. Project the caller's 0x510 row and 112-byte result.
    # Neither adjustment changes the source of set_user.
    adjusted = replace(original, "Option<(bool, bool)>>>,",
                       "Option<(bool, bool)>>>,\n    pub tail: [u64; 29],")
    adjusted = replace(adjusted, "Msg(String) = 0,", "Msg(String) = 0,\n    Other([u128; 6]) = 1,")
    control = replace(adjusted, "users.len() >= 10_000", "users.len() > 10_000")
    shutil.copyfile(HERE / "oracle.rs", work / "src/main.rs")
    env = dict(os.environ, CARGO_HOME=str(dest / "empty"), CARGO_NET_OFFLINE="true",
               CARGO_TARGET_DIR=str(dest), CARGO_ENCODED_RUSTFLAGS="\x1f".join([
                   "-Csave-temps", "-Csymbol-mangling-version=v0", f"-Clink-arg=-Wl,-Map={dest}/map"]))
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j1"]
    for is_control, code in ((True, control), (False, adjusted)):
        (work / "src/switch.rs").write_text(code, encoding="utf-8")
        subprocess.run(cmd, env=env, cwd=work, check=True)
        if is_control:
            rows = (dest / "map").read_text(encoding="utf-8").splitlines()
            row, = [x for x in rows if ":(.text." in x and "8set_user" in x]
            member = Path(row.split(None, 4)[4].split(":(")[0])
            shutil.copyfile(member, dest / "control.o")
            shutil.copy(dest / "release" / EXE, dest / "control")
    # Use the same base crate and value type with one codegen unit to check the default helper.
    rustc = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-Copt-level=3",
             "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0", "-Ccodegen-units=1", "--emit=obj"]
    library, = (dest / "release/deps").glob("libbase-*.rlib")
    subprocess.run(rustc + ["--extern", f"base={library}", "-o", str(dest / "layout.o"),
                            str(HERE / "layout.rs")], env=env, cwd=work, check=True)


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve())
