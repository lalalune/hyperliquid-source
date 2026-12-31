"""Rebuild sequence readers, the slow engine constructor, and a root list visitor."""
import argparse
import os
import re
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from ledger import HERE, ITEMS, ROOT, require, uc

SLOW = "RE-006-i3911-transport-dec24-slow-engine-constructor"
TRACKERS = "RE-009-node115-abci-hst-visit-seq-variant"
LISTS = "RE-002-node115-elf-root-lists"
STARTS = {SLOW: (0x5649680,), TRACKERS: (0x483EA30, 0x483F2A0), LISTS: (0x3D68D40,)}


def source(folder, row):
    if folder.name == SLOW:
        return bytes.fromhex((folder / "rebuilt.hex").read_text())
    if folder.name == LISTS:
        doc = json.loads((folder / "records.json").read_bytes())
        return bytes.fromhex(doc["models"][row["model"]]["body"])
    start = row["source_offset"]
    return (folder / "bodies.bin").read_bytes()[start:start + row["end"] - row["start"]]


def compare(target, folder, selected, paths):
    filename = "census.json" if folder.name in (STATE, TRADE) else "records.json"
    doc = json.loads((folder / filename).read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "packet target")
    rows = [r for r in doc["records"] if r["start"] in selected]
    bodies = {r["start"]: source(folder, r) for r in rows}
    found = {}
    for path in sorted(paths):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(data)
        for _, section, offset, size in obj.functions():
            for row in rows:
                va = row["start"]
                if size != row["end"] - va:
                    continue
                body, fields = obj.body(section, offset, size)
                if body != bodies[va]:
                    continue
                native = target.body(va, size)
                require(target.fdes[va]["end"] == va + size, "function extent")
                require(uc.same_code(body, fields, native) and obj.relaxed(section, offset, body, native),
                        "code differs")
                frame = obj.frame(section, offset)
                result = dict(start=va, end=va + size, packet=folder.name,
                              source_body_sha256=hashlib.sha256(body).hexdigest(),
                              target_body_sha256=hashlib.sha256(native).hexdigest(),
                              compiled={k: frame[k] for k in ("start", *uc.FIELDS, "sites")})
                require(found.setdefault(va, result) == result, f"{va:#x}: conflicting compiler frames")
    require(set(found) == set(selected), f"missing bodies in {folder.name}")
    return list(found.values())


def build(folder, work):
    if folder.name == SLOW:
        spec = importlib.util.spec_from_file_location("slow_engine", folder / "verify.py")
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        shutil.copytree(folder / "source", work / "source")
        (work / "source/out").mkdir()
        for cmd in probe.BUILD:
            subprocess.run(cmd, cwd=work / "source", check=True)
        return (work / "source/out").glob("*.rcgu.o")
    if folder.name == TRACKERS:
        subprocess.run(["bash", folder / "build.sh", work, "16"], check=True)
        return (work / "objects").glob("*.rcgu.o")
    require(folder.name == LISTS, "unknown probe")
    subprocess.run(["bash", folder / "build.sh", work], check=True)
    return (work / "large/objects").glob("*.o")


STATE = "RE-002-node115-state-sequence-writers"
TRADE = STATE + "-b"
PROFILES = [
    (STATE, 6, (0x2200060, 0x2263480, 0x417A2C0)),
    (TRADE, 6, (0x2221CF0,)),
    (TRADE, 4, (0x52971D0,)),
]


def prepare(folder, packet):
    """Mirror the sequence-writer recipes with vendored inputs under a temporary root."""
    shutil.copytree(ITEMS / STATE / "harness", folder)
    if packet.name == TRADE:
        with (packet / "harness.patch").open("rb") as patch:
            subprocess.run(["patch", "-s", "--batch", "-p1"], cwd=folder, stdin=patch, check=True)
    shutil.copytree(ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0", folder / "rmp-serde")
    src = folder / "rmp-serde/src/encode.rs"
    code = src.read_text()
    needle = "    fn from(se: &Serializer<W, C>) -> Self {"
    require(code.count(needle) == 1, "UnknownLengthCompound constructor")
    src.write_text(code.replace(needle, "    #[inline(always)]" + needle[3:]))
    for manifest in [folder / "Cargo.toml", *folder.glob("*/Cargo.toml")]:
        text = re.sub(r'"(\.\./)+(src/)', '"' + str(ROOT) + '/src/', manifest.read_text())
        text = re.sub(r'"(\.\./)+(RE-)', '"' + str(ITEMS) + '/RE-', text)
        manifest.write_text(re.sub(r'^rmp-serde = \{ path = .*', 'rmp-serde = { path = "rmp-serde" }',
                                   text, flags=re.M))


def state_writers(target, work):
    cargo = work / "cargo"
    cargo.mkdir()
    anyhow = ROOT / "src/node115-base/vendor/anyhow-1.0.86"
    (cargo / "config.toml").write_text('[patch.crates-io]\nanyhow={path=' + json.dumps(str(anyhow), sort_keys=True) + '}\n')
    env = dict(os.environ, CARGO_HOME=str(cargo), CARGO_TARGET_DIR=str(work / "target"),
               CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps --cap-lints allow")
    records = []
    for name, units, starts in PROFILES:
        packet, folder = ITEMS / name, work / name
        if not folder.exists():
            prepare(folder, packet)
        flags = (["--features", "trading_state_encoders/r-spot"] if name == STATE else
                 ["-p", "trading_state_encoders", "--no-default-features",
                  "--features", "r-book,r-spot,r-exch,r-trackers"])
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "-j3", "--config",
                        f"profile.release.package.trading_state_encoders.codegen-units={units}", *flags],
                       cwd=folder, env=env, check=True)
        paths = list((work / "target/release/deps").glob("trading_state_encoders_one-*.rcgu.o"))
        records.extend(compare(target, packet, starts, paths))
        # Keep the library dependencies but isolate the next final link.
        for path in paths:
            path.unlink()
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for name, starts in STARTS.items():
        with tempfile.TemporaryDirectory() as tmp:
            folder = ITEMS / name
            paths = build(folder, Path(tmp))
            records.extend(compare(target, folder, starts, paths))
    with tempfile.TemporaryDirectory() as tmp:
        records.extend(state_writers(target, Path(tmp)))
    records.sort(key=lambda r: r["start"])
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "readers.json").read_text(), "reader replay")


if __name__ == "__main__":
    main()
