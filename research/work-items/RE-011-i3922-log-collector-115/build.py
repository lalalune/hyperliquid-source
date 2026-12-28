"""Reproduce the per-block Rust collector from repository sources. Never reads the capture."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DEPS = "cc find-msvc-tools libc shlex tikv-jemallocator tikv-jemalloc-sys bytes once_cell serde serde_json serde_core serde_derive zmij itoa memchr syn proc-macro2 unicode-ident quote".split()


def replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f"expected one occurrence of {before}")
    return text.replace(before, after)


def types():
    # Use the same layout constraints as the scan and range probes.
    start = (HERE.parent / "RE-011-i3922-log-scan-drop/scan.rs").read_text()
    start, sep, _ = start.partition("struct Quota")
    if not sep:
        raise ValueError("missing scan layout")
    start = replace_once(start, "use std::time::{Duration, Instant};", "")
    store = (HERE.parent / "RE-011-i3922-store-range/harness/evm_rpc/src/evm_store.rs").read_text()
    error = store[store.index("#[repr(align(16))]"):store.index("impl From<ReaderError>")]
    error = replace_once(error, "E36,", "Oversize(Box<dyn std::error::Error + Send + Sync>),")
    return start + replace_once(error, "Db(ReaderError),", "Db,")


def stage(out):
    out.mkdir(parents=True)
    manifest = """[workspace]
[package]
name = "log-collector"
version = "0.1.0"
publish = false
edition = "2021"
[lib]
name = "header"
path = "header.rs"
[[bin]]
name = "collector"
path = "collector.rs"
[dependencies]
bytes = "=1.11.1"
once_cell = "=1.21.4"
tikv-jemallocator = "=0.6.0"
serde_core = {version = "=1.0.229", default-features = false}
serde_json = {version = "=1.0.152", features = ["raw_value","unbounded_depth"]}
[profile.release]
lto = "thin"
overflow-checks = true
codegen-units = 16
[patch.crates-io]
"""
    node = ROOT / "src/hl-node"
    deps = tomllib.loads((node / "Cargo.toml").read_text())["patch"]["crates-io"]
    for name in DEPS:
        path = (node / deps[name]["path"]).resolve()
        if not path.is_relative_to(ROOT / "src"):
            raise ValueError(path)
        manifest += f"{name} = {{ path = {json.dumps(str(path))} }}\n"
    (out / "Cargo.toml").write_text(manifest)
    (out / "types.rs").write_text(types())
    for name in ("collector.rs", "header.rs", "cases.rs", "Cargo.lock"):
        shutil.copyfile(HERE / name, out / name)


def cargo(out, *args, target=None, capture=False):
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0",
               CARGO_TARGET_DIR=str(target or out.resolve() / "target"), RUSTFLAGS="")
    cmd = ["cargo", "+1.95.0", *args[:1], "--offline", "--locked", "--release", "--bin", "collector",
           *args[1:]]
    return subprocess.run(cmd, cwd=out, env=env, check=not capture, capture_output=capture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    folder = parser.parse_args().out
    stage(folder)
    cargo(folder, "rustc", "--", "-Csave-temps")
