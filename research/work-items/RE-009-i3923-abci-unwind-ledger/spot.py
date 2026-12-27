"""Compare the named and apart SpotUserState builds with their original compiler bytes."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from ledger import HERE, ITEMS, ROOT, SPOT_PACKET, require, spot_source, uc
from orders import recover_object

VENDORS = {
    "net-utils": (
        "cfg-if",
    ),
    "node-runtime": (
        "autocfg", "byteorder", "num-traits", "proc-macro2", "quote",
        "rmp-serde", "serde", "serde_core", "serde_derive", "syn",
        "unicode-ident",
    ),
    "node115-assets": (
        "equivalent",
    ),
    "node115-base": (
        "chrono", "rustc-hash",
    ),
    "node115-db": (
        "const-hex", "cpufeatures", "rmp",
    ),
    "node115-l1-block-number-precompile": (
        "crunchy", "paste",
    ),
    "node115-risk-outcome-rmp": (
        "fixed-hash", "hex", "impl-serde", "primitive-types", "static_assertions",
        "uint",
    ),
    "node115-risk-spot-hold-reserve": (
        "hashbrown", "indexmap",
    ),
}


def prepare(folder, out):
    harness = folder / "harness"
    shutil.copytree(harness / "src", out / "src")
    packages = tomllib.loads((harness / "Cargo.lock").read_text())["package"]
    text = (harness / "Cargo.toml").read_text() + "\n[patch.crates-io]\n"
    for crate, names in VENDORS.items():
        for name in names:
            version, = [pkg["version"] for pkg in packages if pkg["name"] == name]
            path = ROOT / "src" / crate / "vendor" / f"{name}-{version}"
            text += f'{name} = {{ path = "{path}" }}\n'
    (out / "Cargo.toml").write_text(text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    folder = ITEMS / SPOT_PACKET
    builds = json.loads((folder / "cases.json").read_bytes())["builds"]
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        prepare(folder, out)
        for case, starts in (("named", (0x3BFED80, 0x4D78C10)), ("apart", (0x27596A0,))):
            spec = builds[case]
            subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--target-dir", out / case,
                            "--", "-Csave-temps", "-Csymbol-mangling-version=v0", "-Clinker=true",
                            f"-Ccodegen-units={spec['units']}", *spec["flags"]], cwd=out, check=True)
            for va in starts:
                source, _ = spot_source(va)
                record = recover_object(folder, va, target, out / case / "release/deps", source)
                require(record["target_body_sha256"] == source["target_body_sha256"], "spot body")
                records.append(dict(record, variant=case))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "spot.json").read_text(), "spot replay")


if __name__ == "__main__":
    main()
