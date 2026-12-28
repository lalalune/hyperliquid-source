#!/usr/bin/env python3
"""Negative build: the harness without the build device line. Prints the sizes of the Chain::fold and the
option::IntoIter drops that this build gives (the node fold 0x2b7f4e0 is 194 bytes)."""
import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("event_chain_fold", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)

with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as home:
    src = Path(tmp) / "harness"
    shutil.copytree(PACKET / "harness", src)
    toml = (src / "Cargo.toml").read_text(encoding="utf-8").replace("../../../../src", str(v.ROOT / "src"))
    (src / "Cargo.toml").write_text(toml, encoding="utf-8")
    main = (src / "src/main.rs").read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [line for line in main if "for_each(drop)" not in line]
    assert len(main) - len(kept) == 1
    (src / "src/main.rs").write_text("".join(kept), encoding="utf-8")
    out = Path(tmp) / "target"
    env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], env=env, cwd=src,
                   check=True, capture_output=True)
    sizes = set()
    for p in sorted((out / "release/deps").glob(v.CRATE + "-*.rcgu.o")):
        for name, body, _ in v.functions(p):
            if "chain..Chain" in name and "4fold" in name:
                sizes.add(("Chain::fold", len(body)))
            elif "drop_in_place" in name and "option..IntoIter" in name:
                sizes.add(("drop_in_place of an IntoIter type", len(body)))
    for what, size in sorted(sizes):
        print(what, size, "bytes")
