# SPDX-License-Identifier: MIT
"""Compile the #115 limits reload witness. No linking or running the node."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE.parent / "RE-001-node115-foundation-tracker-reload-ring/harness"
TRIPLE = "x86_64-unknown-linux-gnu"
FLAGS = ["-Clinker=true", "-Csave-temps", "-Csymbol-mangling-version=v0",
         "-Awarnings", f"--remap-path-prefix={ROOT}=/w"]


def build(control=False):
    """Yield the CGU that defines the method, with no cached dependencies."""
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    if not version.startswith("rustc 1.95.0 (59807616e "):
        raise ValueError("select rustc 1.95.0 (59807616e) and cargo from the same toolchain")
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        here = Path(tmp)
        source = (HERE / "probe.rs").read_text(encoding="utf-8")
        if control:
            if source.count("stamp > self.modified") != 1:
                raise ValueError("timestamp control has lost its anchor")
            source = source.replace("stamp > self.modified", "stamp >= self.modified")
        app = here / "probe/harness/app"
        shutil.copytree(HARNESS, app.parent)
        (app / "src/main.rs").write_text(source, encoding="utf-8")
        env = dict(os.environ, CARGO_HOME=str(here / "home"),
                   CARGO_TARGET_DIR=str(here / "target"), CARGO_INCREMENTAL="0",
                   CARGO_ENCODED_RUSTFLAGS="\x1f".join(FLAGS))
        subprocess.run(["cargo", "build", "--release", "--offline", "--locked",
                        "--manifest-path", str(app / "Cargo.toml"), "--target", TRIPLE],
                       cwd=ROOT, env=env, check=True)
        if (here / "home/registry").exists():
            raise ValueError("unexpected registry access")
        deps = here / "target" / TRIPLE / "release/deps"
        found = []
        for path in sorted(deps.glob("tracker_harness-*.tracker_harness.*.rcgu.o")):
            obj = path.read_bytes()
            if obj.startswith(b"\x7fELF") and b"EvmRpcConfigE17reload_if_changed" in obj:
                found.append(obj)
        # A second CGU may refer to the method via the reification shim.
        sys.path.insert(0, str(ROOT / "tools"))
        import unwind_compare_115 as unwind
        objects = [data for data in found if any(
            "EvmRpcConfigE17reload_if_changed" in name and "reify" not in name and size > 100
            for names, _, _, size in unwind.Object(data).functions() for name in names)]
        if len(objects) != 1:
            raise ValueError(f"expected one defining object, got {len(objects)}")
        return objects[0]
