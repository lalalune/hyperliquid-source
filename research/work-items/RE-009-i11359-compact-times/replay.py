#!/usr/bin/env python3
"""Replay the preserved 19-slot report and the current compact clock tests."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i11359-extra"


def run(*cmd, cwd=ROOT, **env):
    subprocess.run(cmd, env={**os.environ, **env}, cwd=cwd, check=True)


def test(node, target):
    run("cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
        node / "Cargo.toml", "--test", "checkpoint_root", CARGO_TARGET_DIR=str(target),
        CARGO_BUILD_JOBS="2", CARGO_NET_OFFLINE="true")


def run_preserved():
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        root = Path(tmp)
        (root / "research").symlink_to(ROOT / "research")
        src = root / "src"
        src.mkdir()
        for sibling in sorted((ROOT / "src").iterdir()):
            if sibling.name != "hl-node":
                (src / sibling.name).symlink_to(sibling)
        node = src / "hl-node"
        shutil.copytree(ROOT / "src/hl-node", node, ignore=shutil.ignore_patterns("target"))
        for old, new in (("checkpoint_root.rs", "src/checkpoint_root.rs"),
                         ("bucket_guards.rs", "src/checkpoint_root/bucket_guards.rs"),
                         ("checkpoint_root_test.rs", "tests/checkpoint_root.rs")):
            shutil.copyfile(HERE / "before" / old, node / new)
        test(node, WORK / "historical-target")


if __name__ == "__main__":
    WORK.mkdir(exist_ok=True, parents=True)
    run("sha256sum", "-c", "before.sha256", cwd=HERE)
    run(sys.executable, "-B", "-c", "import verify; verify.native()",
        PYTHONPATH=str(HERE.parent / "RE-009-node115-rmp-exchange-times"))
    run(sys.executable, "-B", HERE.parent / "RE-009-node115-compact-hlp-cancel-time/check.py")
    if "--before" in sys.argv:
        run_preserved()
    test(ROOT / "src/hl-node", os.environ.get("CARGO_TARGET_DIR", WORK / "live-target"))
