"""Match further unit layouts of the `Action` decoders with #115.

The decoder crate and the comparison rules are those of RE-010-alt-action-deserializers. This packet only adds
builds: its harness with four more codegen-unit limits, and two harnesses in which ordered maps stand beside the
decoders, as in a crate that also holds state (a small one at 3 units, the full one at 2).

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles and searches all target functions again.
--write stores the functions that no window covers yet and registers them.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
BASE = "research/work-items/RE-010-alt-action-deserializers"
spec = importlib.util.spec_from_file_location("alt_action_deserializers", ROOT / BASE / "rebuild.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require = base.require
BODIES, RECORDS = REL + "/bodies.bin", REL + "/comparison.json"
FIXED = Path("/tmp/node115-re005-i3912-decoders")  # one path for every checkout: crate hashes depend on it
BUILDS = [("actions", BASE + "/harness", 1), ("actions", BASE + "/harness", 6), ("actions", BASE + "/harness", 7),
          ("actions", BASE + "/harness", 8), ("maps", REL + "/harness", 3), ("full", REL + "/full", 2)]
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-re005-i3912-decoder-layout-"


def build(target, packet, units):
    require(not target.exists() or not any(target.iterdir()), str(target) + " must be a new or empty directory")
    environment = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(target.resolve()),
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", base.TRIPLE,
                    "--manifest-path", str(FIXED / packet / "Cargo.toml")], check=True, env=environment)
    return base.read_objects(target / base.TRIPLE / "release/deps")


def build_all(directory):
    FIXED.symlink_to(ROOT)  # fails if another build is using it
    try:
        names = [name + "-" + str(units) for name, _, units in BUILDS]
        return [(n, build(directory / n, packet, units)) for n, (_, packet, units) in zip(names, BUILDS)]
    finally:
        FIXED.unlink()


def others():
    """Extents of all windows outside this packet."""
    return [(w["start"], w["end"]) for w in base.load_registry(ROOT)["windows"]
            if w["target"] == "node115" and not w["source"]["path"].startswith(REL + "/")]


def select(image, builds, taken):
    """Uncovered matches that stand on their own evidence, and the build each body came from."""
    accepted, origin = dict(), dict()
    for name, functions in builds:
        for start, found in base.search(image, functions).items():
            if start not in accepted:
                accepted[start], origin[start] = found, name
    everything, _ = base.records(image, accepted, b"")
    differ = base.other_callees(everything)
    dropped = dict(covered=0, drop_glue=0, by_caller=0, other_callees=0)
    kept = dict()
    for start, found in accepted.items():
        end = start + len(found[0][1])
        if any(a < end and start < b for a, b in taken):
            dropped["covered"] += 1
        elif "drop_in_place" in found[0][0]:
            dropped["drop_glue"] += 1
        elif not isinstance(found[1], str):
            dropped["by_caller"] += 1
        elif start in differ:
            dropped["other_callees"] += 1
        else:
            kept[start] = found
    return kept, origin, dropped


def window(record, image, called, again):
    w = base.window(record, image, called, again)
    return dict(w, id=PREFIX + format(record["start"], "x"), evidence=RECORDS,
                source=dict(w["source"], path=BODIES), relocations=dict(w["relocations"], path=RECORDS))


def windows(image, stored):
    called, again = base.reached(image, stored), base.reused(stored)
    return [window(r, image, called, again) for r in stored]


def register(image, stored):
    shard = json.loads(base.SHARD.read_text(encoding="utf-8"))
    shard["windows"] = [w for w in shard["windows"] if not w["source"]["path"].startswith(REL + "/")]
    added, taken = windows(image, stored), others()
    require(not any(a < w["end"] and w["start"] < b for w in added for a, b in taken), "overlap")
    shard["windows"] += added
    base.SHARD.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    for path in (BODIES, RECORDS):
        index["evidence_sha256"][path] = base.digest((ROOT / path).read_bytes())
    INDEX.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    return len(added), sum(w["end"] - w["start"] for w in added)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, metavar="DIR")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = base.Image(base.NODE.read_bytes())
    document, bodies = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        builds = build_all(args.build)
        kept, origin, dropped = select(image, builds, others() if args.write else [])
        if not args.write:  # compare the stored functions only: the registry grows
            starts = set(r["start"] for r in json.loads(document.read_text(encoding="utf-8"))["records"])
            kept = dict((s, f) for s, f in kept.items() if s in starts)
        found, data = base.records(image, kept, b"")
        packed = base.pack(found)
        for r in packed["records"]:
            r["build"] = origin[r["start"]]
        text = json.dumps(packed, separators=(",", ":")) + "\n"
        if args.write:
            print("not stored:", json.dumps(dropped))
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        else:
            require(document.read_text(encoding="utf-8") == text and bodies.read_bytes() == data, "build differs from stored result")
            print("build reproduces comparison.json and bodies.bin")
    stored = base.unpack(json.loads(document.read_text(encoding="utf-8")))
    print(json.dumps(base.measure(image, stored, bodies.read_bytes())))
    if args.write:
        print("registered functions, bytes:", *register(image, stored))


if __name__ == "__main__":
    main()
