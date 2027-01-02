"""Compile the two remap collectors, pending ring, book flags and spot reader."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from ledger import HERE, ITEMS, ROOT, require, uc

REMAP = "RE-009-i3923-signer-remap-collectors-115"
RING = "RE-009-i3923-pending-ring-copy-115"
SPOT = "RE-009-node115-spot-user-state-json-copy"
BOOK = "RE-009-i3923-abci-book-flags-b-37bb4f0"
CASES = [(BOOK, "flags", 0x37BB4F0), (REMAP, "first", 0x2357040),
         (REMAP, "second", 0x5B7A830), (RING, "ring", 0x57D3EB0), (SPOT, "main", 0x2759EB0)]


def build_flags(folder, out):
    """Keep the objects from the book-flags packet's temporary inline variant."""
    ws = out / "ws"
    shutil.copytree(folder / "harness", ws)
    rmp = ROOT / "src/node115-db/vendor/rmp-0.8.14"
    shutil.copytree(rmp, ws / "rmp")
    dec = ws / "rmp/src/encode/dec.rs"
    needle = "pub fn write_f64<W: RmpWrite>"
    text = dec.read_text()
    require(text.count(needle) == 1, "write_f64")
    dec.write_text(text.replace(needle, "#[inline(always)]\n" + needle))
    manifest = ws / "Cargo.toml"
    text = manifest.read_text().replace("../../../../src/", str(ROOT / "src") + "/")
    manifest.write_text(text.replace(str(rmp), str(ws / "rmp")))
    jem = "RE-002-node115-deps-wave-join/jem"
    child = ws / "b/Cargo.toml"
    child.write_text(child.read_text().replace("../../../" + jem, str(ITEMS / jem)))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", manifest, "--target-dir", out / "target"],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)


def recover(folder, variant, va, target, out):
    doc = json.loads((folder / "records.json").read_bytes())
    if folder.name == BOOK:
        build_flags(folder, out)
        row, = doc["records"]
        digest = row["source_body_sha256"]
    else:
        spec = importlib.util.spec_from_file_location("probe", folder / "verify.py")
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        if folder.name == RING:
            probe.build(out)
            row = doc
        else:
            probe.rebuild(variant, out)
            row, = [m for m in doc["models"] if int(m["address"], 16) == va]
        digest = row["body_sha256"]
    size = target.fdes[va]["end"] - va
    code = target.body(va, size)
    require(doc["target_sha256"] == uc.SHA256 and
            hashlib.sha256(code).hexdigest() == row["target_body_sha256"], "target body")
    matches = []
    for path in sorted(out.rglob("*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(raw)
        for names, section, offset, length in obj.functions():
            if length != size:
                continue
            body, fields = obj.body(section, offset, length)
            if hashlib.sha256(body).hexdigest() != digest:
                continue
            if folder.name in (REMAP, SPOT) and not any(re.search(row["symbol"], n) for n in names):
                continue
            require(uc.same_code(body, fields, code) and obj.relaxed(section, offset, body, code),
                    "object relocation check")
            frame = obj.frame(section, offset)
            matches.append({k: frame[k] for k in ("start", *uc.FIELDS, "sites")})
    require(bool(matches) and all(m == matches[0] for m in matches), f"{va:#x}: missing or ambiguous frame")
    return dict(start=va, end=va + size, packet=folder.name, variant=variant, source_body_sha256=digest,
                target_body_sha256=row["target_body_sha256"], compiled=matches[0])


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for name, variant, va in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            row = recover(ITEMS / name, variant, va, target, Path(tmp))
            records.append(row)
            print(hex(va), "reproduced", file=sys.stderr, flush=True)
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "pending.json").read_text(), "pending frame replay")


if __name__ == "__main__":
    main()
