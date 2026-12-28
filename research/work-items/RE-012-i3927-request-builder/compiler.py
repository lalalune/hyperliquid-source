# SPDX-License-Identifier: MIT
"""Compile the request layout with the existing offline Chrono graph."""
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
GRAPH = HERE.parent / "RE-012-i3927-node-runtime-dec25-wave2/harness"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--quiet", "--release",
         "--target", "x86_64-unknown-linux-gnu", "-p", "chrono"]
RUSTC = ["rustc", "+1.95.0", "probe.rs", "--crate-type=lib", "--edition=2024",
         "-Ccodegen-units=1", "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj,llvm-ir"]
LLC = ["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
       "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic",
       "-filetype=obj", "builder.ll", "-o", "builder.o"]


def emit(tmp):
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "t"), CARGO_PROFILE_RELEASE_LTO="false")
    subprocess.run(CARGO, cwd=GRAPH, check=True, env=env)
    deps = tmp / "t/x86_64-unknown-linux-gnu/release/deps"
    chrono, = deps.glob("libchrono-*.rlib")
    shutil.copyfile(HERE / "model.rs", tmp / "probe.rs")
    subprocess.run([*RUSTC, "--extern", f"chrono={chrono}", f"-Ldependency={deps}"], cwd=tmp, check=True)
    return (tmp / "probe.ll").read_text()


def lower(text):
    """Guard every SSA name and dependency with the input module digest."""
    if sha256(text.encode()).hexdigest() != "8b926627e93a4db333869170263f73e20a8c643ec83bf97cfaade9f0aeaa5d23":
        raise ValueError("unexpected request builder IR")
    lines = text.splitlines(True)
    # Read the fractional seconds alongside the date and seconds. This
    # initialized, private clock result stays unchanged through date math.
    for key in ("%17 = getelementptr", "%_8.i.i = load i32"):
        n, = [i for i, line in enumerate(lines) if key in line]
        part = lines.pop(n)
        i, = [i for i, line in enumerate(lines) if " = ashr i32 %self.val" in line]
        lines.insert(i, part)
    text = "".join(lines)
    # Classify and forward from the original action. No writer observes
    # the input slot. Keep both owned cleanup copies with their own drops.
    text = text.replace("dereferenceable(240) %action)\n          to label %bb4",
                        "dereferenceable(240) %2)\n          to label %bb4")
    text = text.replace("dereferenceable(240) %action, i64 240, i1 false)",
                        "dereferenceable(240) %2, i64 240, i1 false)")
    text = re.sub(r"%(\d+)\b", r"%v.\1", text)
    text = text.replace("define void @_ZN5probe7destroy", "define internal void @_ZN5probe7destroy")
    # The stores within each aggregate are independent. The GEPs move
    # together with their stores. No writes cross a call to any helper.
    lines = text.splitlines(True)
    for name in ("_9.i", "_0,"):
        i, = [n for n, line in enumerate(lines) if "store i64 %expiry.sroa.0.0, ptr %"+name in line]
        expiry = lines[i:i+3]
        if name == "_9.i":
            nonce, vault = lines[i+3:i+5], lines[i+5:i+7]
            lines[i:i+7] = vault + nonce + expiry
        else:
            result, nonce = lines[i+3:i+5], lines[i+5:i+7]
            vault, state = lines[i+7:i+9], lines[i+9:i+11]
            lines[i:i+11] = result + vault + state + nonce + expiry
    return "".join(lines)


def build(tmp):
    original = emit(tmp)
    changed = lower(original)
    (tmp / "builder.ll").write_text(changed)
    subprocess.run(LLC, cwd=tmp, check=True)
    return [(tmp / name).read_bytes() for name in ("probe.o", "builder.o")], [
        sha256(t.encode()).hexdigest() for t in (original, changed)]
