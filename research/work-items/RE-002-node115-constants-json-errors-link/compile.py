#!/usr/bin/env python3
"""Compile the pinned original constants harness without executing either binary."""

import argparse
import ast
import hashlib
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
RECIPE = "RE-015-node115-constants-thinlto-byte-matches/verify.py"
PIN = "0710ef39b09a71588a66c158ccbd2ad7d6b7841395939363bc50ad20f0019fcd"
LOCK = "58ba4f894f2ff9d57f97318131ece0148dc479439c86597603ff5e6ef29c3928"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    args = parser.parse_args()
    recipe = (args.evidence_root / RECIPE).read_bytes()
    lock = (HERE / "probe.lock").read_bytes()
    if hashlib.sha256(recipe).hexdigest() != PIN or hashlib.sha256(lock).hexdigest() != LOCK:
        raise ValueError("unexpected constants recipe or lock")
    # Recover just the immutable file literals, leaving the earlier evidence intact.
    module = ast.parse(recipe)
    constants = {n.targets[0].id: ast.literal_eval(n.value)
                 for n in module.body if isinstance(n, ast.Assign)
                 and isinstance(n.targets[0], ast.Name)
                 and n.targets[0].id in {"AWS_NAME_RS", "STATIC_CONFIG_RS"}}
    func, = [n for n in module.body if isinstance(n, ast.FunctionDef)
             and n.name == "compile_thinlto_workspace"]
    writes = [n for n in ast.walk(func) if isinstance(n, ast.Call)
              and isinstance(n.func, ast.Attribute) and n.func.attr == "write_text"]
    files = {}
    for call in writes:
        path = call.func.value
        parts = []
        while isinstance(path, ast.BinOp) and isinstance(path.op, ast.Div):
            parts.append(ast.literal_eval(path.right))
            path = path.left
        if not isinstance(path, ast.Name) or path.id != "root":
            raise ValueError("unexpected harness path")
        value = call.args[0]
        files[Path(*reversed(parts))] = (constants[value.id] if isinstance(value, ast.Name)
                                         else ast.literal_eval(value))
    if len(files) != 7:
        raise ValueError("incomplete constants harness")
    root = args.build_dir.resolve()
    root.mkdir(parents=True, exist_ok=False)
    (root / "Cargo.lock").write_bytes(lock)
    for path, value in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(value)
    subprocess.run(["rustc", "+1.95.0", "-vV"], check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", str(root / "Cargo.toml")],
                   env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target"),
                            RUSTFLAGS="-C save-temps"), check=True)


if __name__ == "__main__":
    main()
