"""Check the compiler frames of five serializers and the order delay."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from ledger import DELAY, HERE, ITEMS, REPLIES, ROOT, reply_source, require, uc
from orders import recover_object

CASES = [("buffered", 0x5483230), ("rsp-probe", 0x54835F0),
         ("solo", 0x51AE110)]


def build(folder, out):
    script = folder / "build.sh"
    if folder.name.endswith("meta-rmp"):
        # The first two builds supply the dependency set from the vendored harness.
        text = script.read_text()
        start = text.index("harness=")
        end = text.index("d=$1/release/deps")
        subprocess.run(["bash", "-c", text[:start] + text[end:], str(script), out], cwd=ROOT, check=True)
    else:
        subprocess.run(["bash", script, out], cwd=ROOT, check=True)


def delay(folder, out):
    jem = ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "--out-dir", out]
    subprocess.run([*flags, "--crate-type=rlib", "--crate-name=tikv_jemallocator", "-Cembed-bitcode=yes",
                    jem], cwd=ROOT, check=True)
    subprocess.run([*flags, "--crate-name=node115_abci_order_delay", "-Ccodegen-units=16", "-Clto=thin",
                    "-Csymbol-mangling-version=v0", "-Csave-temps", "-Clinker=true",
                    "--extern", f"tikv_jemallocator={out}/libtikv_jemallocator.rlib",
                    folder / "harness/src/main.rs"], cwd=ROOT, check=True)


def inspect(va, target, out):
    source, _ = reply_source(va)
    record = recover_object(ITEMS / REPLIES[va], va, target, out, source)
    require(record["target_body_sha256"] == source["target_body_sha256"], "reply target body")
    print(hex(va), "recovered", file=sys.stderr, flush=True)
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        for directory, va in CASES:
            build(ITEMS / REPLIES[va], out)
            records.append(inspect(va, target, out / directory))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        delay(ITEMS / REPLIES[DELAY], out)
        records.append(inspect(DELAY, target, out))
    for va in (0x3671C00, 0x3673480):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "build"
            subprocess.run(["bash", ITEMS / REPLIES[va] / "build.sh", out], cwd=ROOT,
                           stdout=sys.stderr, check=True)
            records.append(inspect(va, target, out / "obj"))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "replies.json").read_text(), "response and order replay")


if __name__ == "__main__":
    main()
