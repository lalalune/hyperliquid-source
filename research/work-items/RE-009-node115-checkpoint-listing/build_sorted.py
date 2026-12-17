"""Build the shared-sort experiment from Cargo's actual dependency artifacts."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def build(root, out):
    artifacts = subprocess.check_output([
        "cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
        "--target-dir", root, "--message-format=json", "--manifest-path", HERE / "Cargo.toml",
    ], text=True)
    libs = {}
    for line in artifacts.splitlines():
        msg = json.loads(line)
        if msg["reason"] == "compiler-artifact":
            for file in msg["filenames"]:
                if file.endswith(".rlib"):
                    libs[msg["target"]["name"]] = file
    cmd = ["rustc", "+1.95.0", "--edition=2024", "--crate-name", "checkpoint_listing",
           "-Copt-level=3", "-Coverflow-checks=yes", "-Cstrip=debuginfo", "-Csave-temps",
           "-L", f"dependency={root}/release/deps", "--out-dir", out]
    for name in ("anyhow", "tikv_jemallocator"):
        cmd.extend(["--extern", name+"="+libs[name]])
    subprocess.run([*cmd, "sorted.rs", "--crate-type=lib", "-Clinker-plugin-lto",
                    "-Zshare-generics=yes"], check=True, cwd=HERE,
                   env={**os.environ, "RUSTC_BOOTSTRAP": "checkpoint_listing"})
    subprocess.run([*cmd, "main.rs", "--crate-type=bin", "-Clto=thin",
                    "--extern", f"checkpoint_listing={out}/libcheckpoint_listing.rlib",
                    "-Cllvm-args=-inline-threshold=210"], check=True, cwd=HERE)
    with tempfile.TemporaryDirectory(prefix="sorted115-") as fixture:
        subprocess.run([out / "checkpoint_listing", fixture+"/fixture"], check=True)


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
