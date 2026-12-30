"""Stage checksum-verified public inputs under work and compile offline."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib

packet = Path(__file__).resolve().parent
lock = packet.parent / "RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock"
work = Path("work/re002-blake3-expand").resolve()
vendor = work / "vendor"
vendor.mkdir(parents=True, exist_ok=True)
assert hashlib.sha256(lock.read_bytes()).hexdigest() == "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557"
names = "blake3 arrayref arrayvec cfg-if cc constant_time_eq shlex find-msvc-tools".split()
for pkg in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]:
    name = pkg["name"]
    if name not in names:
        continue
    folder = name + "-" + pkg["version"]
    archive = work / (folder + ".crate")
    if "--fetch" in sys.argv and not archive.exists():
        subprocess.run(["curl", "-fsS", "--retry", "2", "-o", archive,
                        f"https://static.crates.io/crates/{name}/{archive.name}"], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != pkg["checksum"]:
        raise ValueError(folder)
    with tarfile.open(archive) as crate:
        crate.extractall(vendor, filter="data")
    (vendor / folder / ".cargo-checksum.json").write_text(json.dumps(
        {"files": {}, "package": pkg["checksum"]}), encoding="utf-8")
(work / "Cargo.toml").write_text("""[package]
name = "expand_probe"
version = "0.0.0"
edition = "2021"
[lib]
path = "expand.rs"
[dependencies]
blake3 = "=1.7.0"
[profile.release]
overflow-checks = true
lto = "thin"
[workspace]
""", encoding="utf-8")
(work / "expand.rs").write_bytes((packet / "expand.rs").read_bytes())
subprocess.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="local"',
                "--config", f'source.local.directory="{vendor}"', "build", "--offline",
                "--release", "-j2", "-p", "blake3"], cwd=work, check=True)
deps = work / "target/release/deps"
lib, = deps.glob("libblake3-*.rlib")
out = work / "objects"
out.mkdir(exist_ok=True)
subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=staticlib",
                "-O", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps",
                "--extern", f"blake3={lib}", "-L", f"dependency={deps}", "expand.rs",
                "--out-dir", out], cwd=work, check=True)
