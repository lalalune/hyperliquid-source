"""Regenerate the Wave 5 and Wave 9 ABCI frame comparisons, compiling only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib

from ledger import HERE, ITEMS, ROOT, require, uc

VENDOR = (
    "node115-base/vendor/anyhow-1.0.86",
    "node115-risk-spot-keyed-refresh/vendor/cc-1.14.0",
    "node115-risk-spot-keyed-refresh/vendor/find-msvc-tools-0.1.18",
    "net-utils/vendor/libc-0.2.191",
    "node115-consensus/vendor/shlex-2.0.1",
    "node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
    "node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0",
)


def configure(home):
    home.mkdir()
    with (home / "config.toml").open("w") as stream:
        print("[patch.crates-io]", file=stream)
        for vendor in VENDOR:
            path = ROOT / "src" / vendor
            name = tomllib.loads((path / "Cargo.toml").read_text())["package"]["name"]
            print(name + " = { path = " + json.dumps(str(path), sort_keys=True) + " }", file=stream)


def recover(target, out, wave, variant):
    name = f"RE-009-node115-storage-abci-{variant}-byte-matches"
    folder = ITEMS / name
    spec = importlib.util.spec_from_file_location("wave", folder / "verify.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    probe.compile_thinlto_jemalloc(out)
    census = ITEMS / f"RE-001-node115-first-party-wave{wave}-consolidation/census.json"
    doc = json.loads(census.read_bytes())
    require(doc["target"]["sha256"] == uc.SHA256, "wave target")
    selected = [r for r in doc["records"] if r["source_packet"] == name and r["component"] == "abci"]
    found = {}
    for path in sorted((out / "release/deps").glob("app-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(raw)
        for names, section, offset, length in obj.functions():
            for row in selected:
                if length != row["bytes"]:
                    continue
                code, fields = obj.body(section, offset, length)
                if hashlib.sha256(code).hexdigest() != row["source_body_sha256"]:
                    continue
                va = row["start"]
                native = target.body(va, length)
                require(target.fdes[va]["end"] == row["end"] == va + length, "function extent")
                require(hashlib.sha256(native).hexdigest() == row["target_body_sha256"], "target body")
                require(uc.same_code(code, fields, native) and obj.relaxed(section, offset, code, native),
                        "non-relocation difference")
                frame = obj.frame(section, offset)
                record = dict(start=va, end=va + length, wave=wave, packet=name,
                              source_body_sha256=row["source_body_sha256"],
                              target_body_sha256=row["target_body_sha256"],
                              compiled={k: frame[k] for k in ("start", *uc.FIELDS, "sites")})
                require(found.setdefault(va, record) == record, "ambiguous object frames")
                print(hex(va), uc.cause(frame, target.frame(va)), file=sys.stderr, flush=True)
    require(set(found) == {r["start"] for r in selected}, f"incomplete {variant} build")
    return list(found.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        configure(home)
        os.environ["CARGO_HOME"] = str(home)
        for wave, variant in ((9, "logic-wave2"), (9, "logic-wave3"), (5, "jemalloc-thinlto")):
            records.extend(recover(target, Path(tmp) / "target", wave, variant))
    records.sort(key=lambda r: r["start"])
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "waves.json").read_text(), "wave replay")


if __name__ == "__main__":
    main()
