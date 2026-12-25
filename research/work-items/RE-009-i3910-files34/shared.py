"""Build the original shared sorts without running the generated fixture."""
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(sys.argv[1]).resolve()
    out = root/"shared"
    out.mkdir()
    here = Path("research/work-items/RE-009-node115-checkpoint-listing").resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(root), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1",
               RUSTFLAGS="-C save-temps", RAYON_NUM_THREADS="1", RUSTUP_TOOLCHAIN="1.95.0")
    events = subprocess.check_output(["cargo","+1.95.0","build","--release","--offline","--locked",
                                      "--message-format=json","--manifest-path",here/"Cargo.toml"],env=env)
    libs = {}
    for line in events.splitlines():
        message = json.loads(line)
        if message["reason"]=="compiler-artifact":
            for file in message["filenames"]:
                if file.endswith(".rlib"):
                    libs[message["target"]["name"]] = file
    cmd = ["rustc","+1.95.0","--edition=2024","--crate-name","checkpoint_listing","-Copt-level=3",
           "-Coverflow-checks=yes","-Cstrip=debuginfo","-Csave-temps","-L",f"dependency={root}/release/deps",
           "--out-dir",out]
    for name in ("anyhow","tikv_jemallocator"):
        cmd.extend(["--extern",name+"="+libs[name]])
    subprocess.run([*cmd,"sorted.rs","--crate-type=lib","-Clinker-plugin-lto","-Zshare-generics=yes"],
                   cwd=here,env=dict(env,RUSTC_BOOTSTRAP="checkpoint_listing"),check=True)
    subprocess.run([*cmd,"main.rs","--crate-type=bin","-Clto=thin",
                    "--extern",f"checkpoint_listing={out}/libcheckpoint_listing.rlib",
                    "-Cllvm-args=-inline-threshold=210"],cwd=here,env=env,check=True)


if __name__ == "__main__":
    main()
