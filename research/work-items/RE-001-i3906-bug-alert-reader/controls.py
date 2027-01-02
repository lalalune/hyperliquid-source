"""Measure two missed builds in a disposable build.sh output directory."""
from pathlib import Path
import os
import subprocess
import sys

from replay import Object, ROOT, digest, require, SHA256

folder = Path(sys.argv[1]).resolve()
require(folder.parent == ROOT / "work" and folder.name.startswith("alert115."), "scratch folder")
src = folder / "l/src/lib.rs"
require(not src.is_symlink() and src.resolve().is_relative_to(folder), "scratch input")
positive = src.read_text()
lines = positive.splitlines(keepends=True)
print("Node #115", SHA256)
try:
    for label, skip, expected in (("omit Vec and Texts", ("Vec<BugAlertAck>", "::<Texts>"), 2666),
                                  ("omit all four neighboring JSON readers", ("::<Ignore>", "Vec<BugAlertAck>",
                                    "::<Texts>", "::<(u64, u64)>"), 5231)):
        trial = [line for line in lines if not ("serde_json::from_str" in line and any(s in line for s in skip))]
        require(len(lines)-len(trial) == len(skip), "control inputs")
        src.write_text("".join(trial))
        env = dict(os.environ, CARGO_TARGET_DIR=str(folder / "target"), CARGO_PROFILE_RELEASE_CODEGEN_UNITS="4",
                   RUSTFLAGS=f"-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix={ROOT}=/reconstruction")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--target", "x86_64-unknown-linux-gnu", "-j2", "--features", "alerts-json,io-drop-value"],
                       cwd=folder, env=env, check=True)
        candidates = []
        for path in sorted((folder / "target/x86_64-unknown-linux-gnu/release/deps").glob("*.rcgu.o.rcgu.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                if any(all(s in n for s in ("StrRead", "deserialize_struct", "BugAlertAck", "Visitor")) for n in names):
                    candidates.append(obj.body(sec, off, size)[0])
        [raw] = candidates
        print(label, len(raw), digest(raw))
        require(len(raw) == expected, "negative control changed")
finally:
    src.write_text(positive)
