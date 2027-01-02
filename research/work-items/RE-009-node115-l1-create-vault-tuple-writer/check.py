"""Rebuild rmp_serde::encode::write_named for the tuple (Address, CreateVaultAction) and compare it with node 115.
Usage: check.py --out DIR [--write]"""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

FLAGS = "-Csave-temps -Cllvm-args=--import-instr-limit=65"
EXPECTED = {
    0x41D4C70: ("write_named", "rmp_serde::encode::write_named::<Vec<u8>, (Address, CreateVaultAction)>, "
                               "owned Vec<u8> writer, called by the vault address hash 0x38d2ef0"),
}


def build(out, probe):
    """harness.build with one extra LLVM flag: the ThinLTO import limit used by the RE-010 action-wire builds."""
    target = Path(out).resolve() / probe.parent.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": FLAGS, "CARGO_INCREMENTAL": "0"}
    for stale in sorted((target / "release/deps").glob("app-*")):
        stale.unlink()
    for command in (["fetch", "--locked"], ["build", "--release", "--locked", "--offline"]):
        subprocess.run(["cargo", "+1.95.0", *command, "--manifest-path", str(probe / "Cargo.toml")],
                       cwd=harness.ROOT, env=env, check=True)
    return sorted(p for p in sorted((target / "release/deps").glob("app-*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF")


if __name__ == "__main__":
    harness.build = build
    harness.main(HERE, EXPECTED)
