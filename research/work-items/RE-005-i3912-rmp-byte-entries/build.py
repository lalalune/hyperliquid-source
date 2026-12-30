"""Prepare a temporary offline harness using only repository dependencies."""
from pathlib import Path
import shutil
import subprocess
import sys


def build(out, mode):
    packet = Path(__file__).resolve().parent
    out = Path(out).resolve()
    (out / "src").mkdir(parents=True)
    shutil.copy(packet / f"{mode}.rs", out / "src/lib.rs")
    shutil.copy(packet / "Cargo.lock", out)
    manifest = (packet / "Cargo.toml.in").read_text(encoding="utf-8").replace("@ROOT@", str(Path.cwd()))
    (out / "Cargo.toml").write_text(manifest, encoding="utf-8")
    crate = "rmp-0.8.14"
    shutil.copytree(Path("src/node115-db/vendor") / crate, out / crate)
    module = out / crate / "src/encode/mod.rs"
    text = module.read_text(encoding="utf-8")
    signature = "pub fn write_map_len<"
    if text.count(signature) != 1:
        raise ValueError("unexpected rmp source")
    module.write_text(text.replace(signature, "#[inline(never)]\n" + signature), encoding="utf-8")
    target = "x86_64-unknown-linux-gnu"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                    "--target", target, "--target-dir", str(out / "target"), "--lib", "--",
                    "--emit=obj", "-Csave-temps", "-Copt-level=2", "-Cpasses=argpromotion",
                    "-Ccodegen-units=2"], check=True, cwd=out)
    return sorted((out / "target" / target / "release/deps").glob(
        "alt_action_harness-*.alt_action_harness.*-cgu.*.rcgu.o"))


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2])
