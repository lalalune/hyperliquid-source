"""Run the reference offline against a checksum-pinned public chrono archive."""
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

version = "0.4.45"
digest = "1aa79e62e7697b8e29b513a68abacf485adcd1fe8284a4316c5ae868e6633327"
archive_name = f"chrono-{version}.crate"
if len(sys.argv) == 2:
    archive = Path(sys.argv[1])
else:
    homes = [Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")), Path.home() / ".cargo"]
    archive = next((p for home in homes for p in (home / "registry/cache").glob(f"*/{archive_name}")), None)
    if archive is None:
        sys.exit(f"Supply the local path to {archive_name}")
if not (hashlib.sha256(archive.read_bytes()).hexdigest() == digest):
    raise AssertionError()
root = Path.cwd()
vendor = root / "src/node-runtime/vendor"
def local(path):
    return "{ path = " + json.dumps(str(path)) + " }"

with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    with tarfile.open(archive) as crate:
        crate.extractall(work, filter="data")
    # Minimal offline build manifest for chrono's default-features=false library.
    # Only the manifest is adapted; the packaged Rust source is compiled as shipped.
    chrono = work / f"chrono-{version}"
    (chrono / "Cargo.toml").write_text(
        '[package]\nname="chrono"\nversion="0.4.45"\nedition="2021"\n[dependencies]\n'
        + "num-traits=" + local(vendor / "num-traits-0.2.19") + "\n[lints.rust]\nunexpected_cfgs=\"allow\"\n"
    )
    (work / "Cargo.toml").write_text(
        '[package]\nname="compare-oracle-time"\nversion="0.1.0"\nedition="2021"\n'
        '[[bin]]\nname="compare"\npath="reference.rs"\n[dependencies]\n'
        + "chrono=" + local(chrono) + "\nnode115-oracle-entry-lifecycle="
        + local(root / "src/node115-oracle-entry-lifecycle") + "\n[patch.crates-io]\nautocfg="
        + local(vendor / "autocfg-1.5.1") + "\n"
    )
    (work / "reference.rs").write_bytes(Path(__file__).with_name("reference.rs").read_bytes())
    subprocess.run(["cargo", "run", "--quiet", "--offline", "--manifest-path", str(work / "Cargo.toml")], check=True)
