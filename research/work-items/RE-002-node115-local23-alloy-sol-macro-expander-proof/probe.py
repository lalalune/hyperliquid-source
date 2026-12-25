"""Compile only the local source comparison, in a temporary offline workspace."""
from pathlib import Path
import subprocess
import tempfile

base = Path("src/node115-l1-block-number-precompile").resolve()
source = Path(__file__).resolve().with_name("probe.rs")
patches = (base / "Cargo.toml").read_text().split("[patch.crates-io]")[1]
with tempfile.TemporaryDirectory(dir="work") as wd:
    root = Path(wd).resolve()
    (root / "Cargo.toml").write_text(f"""
[package]
name = "address-probe"
version = "0.1.0"
edition = "2021"
[workspace]
[[bin]]
name = "address-probe"
path = "{source}"
[dependencies]
alloy-primitives = {{ version = "=1.7.3", default-features = false }}
alloy-sol-types = {{ version = "=1.7.3", default-features = false }}
[patch.crates-io]
""" + patches.replace('path = "', f'path = "{base}/'))
    (root / "Cargo.lock").write_bytes((base / "Cargo.lock").read_bytes())
    subprocess.run(["cargo", "+1.95.0", "run", "--offline", "-q", "-j1",
                    "--target-dir", str(root / "target")], cwd=root, check=True)
