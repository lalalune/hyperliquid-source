"""Rebuild one order gate and check its frame separately at each registered start."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from ledger import HERE, ITEMS, ROOT, require, uc

PACKET = "RE-009-i3923-hyperliquidity-ensure-orders-115"


def build(out):
    packet = ITEMS / PACKET
    manifest = (packet / "harness/Cargo.toml").read_text()
    manifest = manifest.replace("../../../../src/", str(ROOT / "src") + "/")
    jem = ITEMS / "RE-002-node115-deps-wave-join/jem"
    manifest = manifest.replace('tikv-jemallocator = "=0.6.0"', f'jem_abi = {{ path = "{jem}" }}')
    for dep in ("cfg-if-1.0.5", "libc-0.2.191", "lock_api-0.4.14", "parking_lot-0.12.3",
                "parking_lot_core-0.9.12", "scopeguard-1.2.0", "smallvec-1.16.6"):
        path = ROOT / "src/net-utils/vendor" / dep
        patch = f'{dep.rsplit("-", 1)[0]} = {{ path = "{path}" }}'
        manifest = manifest.replace("[patch.crates-io]", "[patch.crates-io]\n" + patch)
    (out / "Cargo.toml").write_text(manifest)
    (out / "deps.rs").write_bytes((packet / "harness/deps.rs").read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", out / "Cargo.toml", "--release",
                    "--offline", "--target-dir", out / "target"], cwd=ROOT, check=True)
    deps = out / "target/release/deps"
    lib, = deps.glob("libjem_abi-*.rlib")
    (deps / "libtikv_jemallocator-abi.rlib").symlink_to(lib)
    subprocess.run(["bash", packet / "build.sh", out / "objects", deps], cwd=ROOT, check=True)


ENTRY = "RE-009-node115-abci-history-record-entry"


def recover(folder, va, target, out):
    filename = "records.json" if folder.name == PACKET else "compiled.json"
    doc = json.loads((folder / filename).read_bytes())
    row, = [r for r in doc["records"] if r["start"] == va]
    require(doc["target_sha256"] == uc.SHA256, "target")
    return recover_object(folder, va, target, out, row)


def recover_object(folder, va, target, out, row):
    size = row["end"] - va
    code = target.body(va, size)
    digest = row["source_body_sha256"]
    require(target.fdes[va]["end"] == va + size, "target")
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
            require(uc.same_code(body, fields, code) and obj.relaxed(section, offset, body, code),
                    "object relocation check")
            frame = obj.frame(section, offset)
            matches.append({k: frame[k] for k in ("start", *uc.FIELDS, "sites")})
    require(bool(matches) and all(m == matches[0] for m in matches), f"{va:#x}: missing or ambiguous frame")
    return dict(start=va, end=va + size, packet=folder.name, source_body_sha256=digest,
                target_body_sha256=hashlib.sha256(code).hexdigest(), compiled=matches[0])


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        entry = ITEMS / ENTRY
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                        "--crate-type=bin", "--crate-name", "probe", "-Csave-temps", "-Ccodegen-units=1",
                        "--out-dir", out, entry / "probe/src/main.rs"], check=True, cwd=ROOT)
        records = [recover(entry, 0x420B9C0, target, out),
                   recover(ITEMS / (ENTRY + "-copy"), 0x2754C70, target, out)]
        build(out)
        for va in (0x2D1D600, 0x5185200, 0x5185480):
            records.append(recover(ITEMS / PACKET, va, target, out / "objects"))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "orders.json").read_text(), "order and history replay")


if __name__ == "__main__":
    main()
