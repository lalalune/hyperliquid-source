"""Prepare a temporary offline harness using only repository dependencies."""
from pathlib import Path
import shutil
import subprocess
import sys


def build(out, units):
    packet = Path(__file__).resolve().parent.parent / "RE-005-i3912-tagged-vote-rmp"
    out = Path(out).resolve()
    (out / "src").mkdir(parents=True)
    shutil.copy(packet / "probe.rs", out / "src/lib.rs")
    shutil.copy(packet / "Cargo.lock", out)
    manifest = (packet / "Cargo.toml.in").read_text(encoding="utf-8").replace("@ROOT@", str(Path.cwd()))
    source = Path("src/node115-alt-trading-action-serialize").resolve()
    model = out / "model"
    shutil.copytree(source, model, ignore=shutil.ignore_patterns("target"))
    config = model / "Cargo.toml"
    config.write_text(config.read_text(encoding="utf-8").replace("[workspace]", "").replace('path = "../node', f'path = "{source.parent}/node'), encoding="utf-8")
    vote = model / "src/vote_global.rs"
    text = vote.read_text(encoding="utf-8")
    for arm, payload in [("L_", "BTreeSet<u32>"), ("X_", "Vec<Index>")]:
        old = f"{arm}({payload})"
        if text.count(old) != 1:
            raise ValueError(old)
        text = text.replace(old, f"{arm}(crate::unvalidated::UnvalidatedCollection<{payload}>)")
    vote.write_text(text, encoding="utf-8")
    (out / "Cargo.toml").write_text(manifest.replace(str(source), str(model)), encoding="utf-8")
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
                    f"-Ccodegen-units={units}"], check=True, cwd=out)
    return sorted((out / "target" / target / "release/deps").glob(
        "alt_action_harness-*.alt_action_harness.*-cgu.*.rcgu.o"))


if __name__ == "__main__":
    build(sys.argv[1], int(sys.argv[2]))
