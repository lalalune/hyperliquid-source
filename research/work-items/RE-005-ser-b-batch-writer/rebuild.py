"""Reproduce the negative batch extent comparison. Only compile the probe."""
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / "verify.py"))
V = P["V"]
require = P["require"]


def prepare(root):
    shutil.copytree(HERE / "harness", root / "harness")
    fork = root / "src/bincode-fork"
    shutil.copytree(V["FORK"], fork / "src")
    manifest = (V["FORK"].parent / "Cargo.toml").read_text(encoding="utf-8")
    for name in tomllib.loads(manifest)["dependencies"]:
        (root / "src" / name).symlink_to(P["ROOT"] / "src" / name)
    # The production dependency uses edition 2024. The one incompatible
    # construct is in an unrelated reader. Adapt only a temporary copy.
    (fork / "Cargo.toml").write_text(manifest.replace('edition = "2024"', 'edition = "2021"'), encoding="utf-8")
    reader = fork / "src/de.rs"
    old = "if let Some(remaining) = self.reader.remaining_len()\n            && remaining < len"
    new = "if self.reader.remaining_len().is_some_and(|remaining| remaining < len)"
    require(reader.read_text(encoding="utf-8").count(old) == 1, "review edition compatibility")
    reader.write_text(reader.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")


def compare(deps):
    rows = {}
    extents = P["EXTENTS"] | {0x59D5EA0: 1654, 0x4EFF5F0: 854}
    paths = [path for binary in ("probe", "readers") for path in deps.glob(binary + "-*.rcgu.o")]
    for path in paths:
        if not any(n in path.name for n in (".bincode_fork.", ".probe.", ".readers.")):
            continue
        obj = V["UW"]["Object"](path.read_bytes())
        for name, kind, idx, value, length in obj.syms:
            if kind != 2 or not idx:
                continue
            if "BlockHeaderWire20decode_with_calendar" in name:
                key = 0x59D5EA0
            elif "bincode_fork..de..ReplayWire" in name and "6decode" in name:
                key = 0x4EFF5F0
            elif "bincode_fork..batch..Entry" in name:
                symbols = [obj.syms[sym][0] for _, _, _, sym in obj.rel[idx]]
                key = P["WRITE"] if "memcpy" in symbols else P["SIZE"]
            elif "bincode_fork3enc12encode_sized" in name:
                require(sum("batch..encode..Batch" in obj.syms[r[3]][0] for r in obj.rel[idx]) == 2,
                        "both passes")
                key = P["BATCH"]
            else:
                continue
            require(key not in rows and value == 0 and length == len(obj.section(idx)), "extent")
            rows[key] = (length, len(obj.rel[idx]))
    require(set(rows) == set(extents), "missing object functions")
    for a, target in extents.items():
        length, count = rows[a]
        print(f"{a:#x} target={target} object={length} relocations={count}")
        require(length != target, "recheck extent and references before any comparison")
    print("All five extents differ. No placement, masking or credit.")


if __name__ == "__main__":
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler == V["COMPILER"], "compiler version")
    print(compiler)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        prepare(base)
        for binary in ("probe", "readers"):
            subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                            "--target-dir", str(base / "target"), "-j4", "--bin", binary,
                            "--", "-Csave-temps"], cwd=base / "harness", check=True)
        compare(base / "target/release/deps")
