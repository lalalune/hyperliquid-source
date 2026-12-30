"""Build only, using the prior packet's vendored graph and compile-only driver."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BASE = PACKET.parent / "RE-012-node115-replay-cold-quorum-load"


def build(out):
    out = out.resolve()
    model = out / "model"
    shutil.copytree(BASE / "model", model, ignore=shutil.ignore_patterns("target"))
    for name, prefix in [("Cargo.toml", "../../../../"), ("node/Cargo.toml", "../../../../../")]:
        path = model / name
        path.write_text(path.read_text(encoding="utf-8").replace(prefix, str(ROOT) + "/"), encoding="utf-8")
    src = model / "node/src"
    main = src / "main.rs"
    main.write_text(main.read_text(encoding="utf-8").replace("use node::node;", "mod node;"), encoding="utf-8")
    shutil.copyfile(PACKET / "node.rs", src / "node.rs")
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), RUSTC_BOOTSTRAP="1",
               RUSTFLAGS="-Zshare-generics=no -Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--bin", "hl", "-j5", "--locked",
                    "--offline", "--release", "-q"], cwd=model, env=env, check=True)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
