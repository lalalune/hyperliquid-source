"""Build two Alloy RLP writer paths for comparison with the node 115 storage root."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

if not __debug__:
    raise RuntimeError("Use Python without -O")

HERE = Path(__file__).resolve().parent
JEM = Path("research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs")
JEM_SHA = "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789"
ARCHIVES = {
    "alloy-rlp-0.3.16": "24671b1f62edcf0f9b62994c7bf72cd621a04a4b99f5020ece1a647b40e2f103",
    "alloy-genesis-2.1.1": "027ba57264c5d05e4ff52e6090b3592e7526f5d5f5a844add6bbdd17c071c911",
    "keccak-asm-0.1.8": "dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee",
    "ruint-1.20.1": "2973657b5127d510e230f5c63d2d106af9c8f79393d8b9f4647323e8196bdde5",
    "sha3-asm-0.1.8": "a6287fd675f713484342a89cbf0a386abef5f15919cfad607e5e1f19e1e15331",
}
FILES = {
    "probe.toml": "6cf142daee831705b415d00d7dae1baa6763b5f6ee90db15f4f716060095abec",
    "probe.lock": "4d6d4c18af46f2e77a6988eb5a70d0ff9383e230176eb460fc4ec161e31a5578",
    "capture.py": "b734c6b3b240f2e0bc5d1145a01a6be2c2e3b03d4a0c3e8371a9911c4e1dd48d",
    "driver.rs": "cf994ebf7d544e4d236f4eccedfc3b0726e7d794b0bea4d225c8bbface50e10d",
    "blank.rs": "fce86057f61f1b4150d10dcb1c850a4f110c02a7adf5b88a845a0d323a2b24d3",
}
ORIGINAL = "b5d07de8097ab67764534138a03dd41bbce3acf65f4baa3d6326c84bdf5b7e54"
SPARE = "8d50b7f95929a7b0d798c0cfbb20cc229e2a4e975d79f03eafa9d6fd6ac9e102"


def read(path, digest):
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, path
    return data


def prepare(src, archives, jem):
    for name, pin in ARCHIVES.items():
        with tarfile.open(fileobj=io.BytesIO(read(archives / (name + ".crate"), pin)), mode="r:gz") as archive:
            archive.extractall(src, filter="data")
    for item, digest in FILES.items():
        dest = item.replace("probe.", "Cargo.")
        (src / dest).write_bytes(read(HERE / item, digest))
    (src / "capture.py").chmod(0o700)
    (src / "jem_abi.rs").write_bytes(read(jem, JEM_SHA))


def choose_spare_writer(src):
    # Local code-generation hypothesis. The original archive stays unchanged.
    file = src / "alloy-rlp-0.3.16/src/encode.rs"
    body = read(file, ORIGINAL).decode()
    start = body.index("    // SAFETY:", body.index("pub fn encode_fixed_size"))
    end = body.index("    value.encode", start)
    file.write_text(body[:start] + "    let mut out = vec.spare_capacity_mut();\n" + body[end:], encoding="utf-8")
    read(file, SPARE)


def build(src, out):
    deps = src / "target/release/deps"
    remap = f"--remap-path-prefix={src}=probe"
    env = dict(os.environ, CARGO_TARGET_DIR=str(src / "target"), RUSTFLAGS=remap)
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked", "--lib", "-j2"],
                   cwd=src, check=True, env=env)
    flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
             "-L", f"dependency={deps}", remap]
    ext = []
    for n in ("alloy_trie", "alloy_primitives", "alloy_eips", "alloy_serde", "serde"):
        path, = deps.glob(f"lib{n}-*.rlib")
        ext.extend(["--extern", f"{n}={path}"])
    commands = [
        ["--crate-name=jem_abi", "--crate-type=lib", "-Clinker-plugin-lto", "jem_abi.rs",
         "-o", "libjem_abi.rlib"],
        ["--crate-name=alloy_genesis", "--crate-type=lib", "-Clinker-plugin-lto", "-Ccodegen-units=16",
         "--cfg", 'feature="std"', *ext, "alloy-genesis-2.1.1/src/lib.rs", "-o", "liballoy_genesis.rlib"],
        ["--crate-name=run", "--crate-type=bin", "-Clto=thin", "-Ccodegen-units=16", "--extern",
         "alloy_genesis=liballoy_genesis.rlib", *ext[:2], "--extern", "jem_abi=libjem_abi.rlib",
         f"-Clinker={src/'capture.py'}", "driver.rs", "-o", "run"],
    ]
    out.mkdir()
    for command in commands:
        subprocess.run(flags + command, cwd=src, env=dict(env, HASH_OBJECTS=str(out)), check=True)
    print(out.name, len(list(out.glob("*.o"))), "saved objects")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--jem", type=Path, default=JEM)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    folder = args.target.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        path = Path(tmp)
        prepare(path, args.archives, args.jem)
        build(path, folder / "release")
        choose_spare_writer(path)
        build(path, folder / "spare")
