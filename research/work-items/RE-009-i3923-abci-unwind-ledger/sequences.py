"""Rebuild the default and agent-elements sequence writers using local crates."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from ledger import HERE, ITEMS, ROOT, require, uc
from orders import recover_object

PACKET = "RE-001-node115-agent-rmp-sequences"
VENDORS = {
    "node-runtime": ("proc-macro2-1.0.107", "quote-1.0.47", "unicode-ident-1.0.27", "serde_core-1.0.229",
                     "autocfg-1.5.1", "num-traits-0.2.19", "serde-1.0.229", "syn-3.0.10", "zmij-1.0.23",
                     "serde_derive-1.0.229", "serde_json-1.0.154", "byteorder-1.5.0", "itoa-1.0.19", "memchr-2.8.3"),
    "node115-base": ("chrono-0.4.38", "anyhow-1.0.86"),
    "node115-db": ("rmp-0.8.14",),
    "node115-l1-block-number-precompile": ("paste-1.0.15",),
}


def prepare(folder, out):
    h = out / "src"
    shutil.copytree(folder / "harness", h)
    shutil.copytree(ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0", h / "rmp-serde")
    shutil.copytree(ROOT / "src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0", h / "impl-serde")
    # Apply the same two edits as the packet's build.sh, only in temporary copies.
    subprocess.run(["sed", "-i", r"/^\[dev-dependencies/,/^$/d; /^\[\[bench/,/^$/d", "impl-serde/Cargo.toml"],
                   cwd=h, check=True)
    encode = h / "rmp-serde/src/encode.rs"
    text = encode.read_text()
    needle = "fn from(se: &Serializer<W, C>) -> Self {"
    require(text.count(needle) == 1, "buffer constructor")
    encode.write_text(text.replace(needle, "#[inline(always)] " + needle))
    for pkg in ("app", "fu"):
        manifest = h / pkg / "Cargo.toml"
        text = manifest.read_text().replace("1.0.228", "1.0.229")
        text = text.replace('features = ["serde"]', 'default-features = false, features = ["serde", "std"]')
        jem = ITEMS / "RE-002-node115-deps-wave-join/jem"
        manifest.write_text(text.replace('tikv-jemallocator = "=0.6.0"',
                                         f'tikv-jemallocator = {{ package="jem_abi", path="{jem}" }}'))
    with (h / "Cargo.toml").open("a") as manifest:
        for crate, packages in VENDORS.items():
            for package in packages:
                path = ROOT / "src" / crate / "vendor" / package
                manifest.write(f'\n{package.rsplit("-", 1)[0]} = {{ path = "{path}" }}\n')
    return h


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    folder = ITEMS / PACKET
    doc = json.loads((folder / "census.json").read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "sequence target")
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        h = prepare(folder, out)
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="12",
                   RUSTFLAGS="-C save-temps --cap-lints allow")
        for case, va in (("", 0x41B97D0), ("agent-elements", 0x4147640)):
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--target-dir", out / "target",
                            "--features", "app/" + case if case else ""], cwd=h, env=env, check=True)
            objects = out / "target/release/deps"
            source, = [row for row in doc["records"] if row["start"] == va]
            records.append(recover_object(folder, va, target, objects, source))
            # Keep objects from different feature selections separate.
            saved = out / (case or "default")
            saved.mkdir()
            for path in objects.glob("*.rcgu.o"):
                path.rename(saved / path.name)
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "sequences.json").read_text(), "sequence replay")


if __name__ == "__main__":
    main()
