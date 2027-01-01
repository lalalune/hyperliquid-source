#!/usr/bin/env python3
"""Replay the base and current compact root reports without modifying a checkout."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work" / "i11359-guards"


def run(*args, cwd=ROOT, **env):
    subprocess.run(args, cwd=cwd, env={**os.environ, **env}, check=True)


def test(folder, label):
    print(label, flush=True)
    target = WORK / label if label == "before" else os.environ.get("CARGO_TARGET_DIR", WORK / label)
    run("cargo", "+1.95.0", "test", "--locked", "--offline",
        "--manifest-path", folder / "Cargo.toml", "--test", "checkpoint_root",
        CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="2")


def baseline():
    # Only the report and its integration test are historical snapshots.
    # Use the same manifest, lockfile, sibling crates and fixture paths.
    with tempfile.TemporaryDirectory(dir=WORK) as temp:
        base = Path(temp)
        (base / "research").symlink_to(ROOT / "research", target_is_directory=True)
        src = base / "src"
        src.mkdir()
        for crate in sorted((ROOT / "src").iterdir()):
            if crate.name != "hl-node":
                (src / crate.name).symlink_to(crate)
        node = src / "hl-node"
        shutil.copytree(ROOT / "src" / "hl-node", node, ignore=shutil.ignore_patterns("target"))
        shutil.copyfile(HERE / "before/checkpoint_root.rs", node / "src/checkpoint_root.rs")
        shutil.copyfile(HERE / "before/checkpoint_root_test.rs", node / "tests/checkpoint_root.rs")
        test(node, "before")


def main():
    WORK.mkdir(exist_ok=True, parents=True)
    run("sha256sum", "-c", HERE / "inputs.sha256")
    run("sha256sum", "-c", "MANIFEST.sha256", cwd=HERE.parent / "RE-009-i11359-hl-node-root-inputs")
    run(sys.executable, "-B", HERE.parent / "RE-009-node115-checkpoint-to-root-slots/verify.py")
    run(sys.executable, "-B", "-c", "import verify; verify.native()",
        PYTHONPATH=str(HERE.parent / "RE-009-node115-rmp-exchange-bucket-guards"))
    baseline()
    test(ROOT / "src/hl-node", "after")


if __name__ == "__main__":
    main()
