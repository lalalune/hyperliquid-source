#!/usr/bin/env python3
"""Compare rustc output with two #115 `save_l4_snapshots.rs` FDEs. Static; runs no node code."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-002-node115-std-census")]
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCES = ["harness/Cargo.lock", "harness/Cargo.toml", "harness/mybin/Cargo.toml",
           "harness/mybin/src/main.rs", "harness/mylib/Cargo.toml", "harness/mylib/src/lib.rs"]
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
SYMBOL = "5mylib4save13save_snapshot"
LOCATIONS = {0x642CD18: ("info_server/src/save_l4_snapshots.rs", 51, 45),
             0x642CD30: ("info_server/src/save_l4_snapshots.rs", 51, 80)}
DEALLOC, ABORT, UNWIND = 0x64DF4A0, 0x64DF4C0, 0x63F0A50
DEQUE, MAP, ROWS = 0x24FBEB0, 0x247CC70, 0x2776B70


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def destinations(wide, narrow, collect):
    """Linked destination of every relocation, in field order."""
    return [0x2785D10, wide, collect, 0x2DAFF70, 0x642CD30, 0x26A4290, 0x2774990, narrow,
            0x642CD18, 0x26A4970, MAP, DEQUE, DEALLOC, DEALLOC, UNWIND, ROWS, UNWIND, ABORT]


TARGETS = [
    (0x273BB10, 0x273BD19, destinations(0x22B6490, 0x22B7510, 0x231EF30)),
    (0x273BD20, 0x273BF29, destinations(0x22B7D50, 0x22B6CD0, 0x231E880)),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, "target digest")
        self.sections = sections(self.data)
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        offset = row["offset"] + va - row["address"]
        return self.data[offset:offset + size]

    def locations(self):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        found = {}
        for slot, _, addend in struct.iter_unpack(
                "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]]):
            if slot in LOCATIONS:
                size, line, column = struct.unpack("<QII", self.read(slot + 8, 16))
                found[slot] = (self.read(addend, size).decode(), line, column)
        return found


def build(target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for old in (target_dir / "release/deps").glob("my*"):
        old.unlink()
    for source in ("mylib/src/lib.rs", "mybin/src/main.rs"):
        (HERE / "harness" / source).touch()
    subprocess.run(BUILD, cwd=HERE / "harness", env=env, check=True)
    bodies = []
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, code, rows in object_functions(raw):
            if SYMBOL in names[0]:
                bodies.append((re.sub(r"17h[0-9a-f]{16}E$", "", names[0]), bytes(code),
                               [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows]))
    return bodies


def generate(node, target_dir):
    built, records, bodies = build(target_dir), [], b""
    for start, end, _ in TARGETS:
        target = node.read(start, end - start)
        hits = [b for b in built if len(b[1]) == len(target)
                and compare(b[1], target, b[2])["relocation_qualified"]]
        require(len(hits) == 1, f"{start:#x}: expected one compiled match, found {len(hits)}")
        symbol, code, relocations = hits[0]
        result = compare(code, target, relocations)
        records.append({"id": f"node115-info-api-i3921-{start:x}", "start": start, "end": end,
                        "symbol": symbol, "source_offset": len(bodies), "target_sha256": sha(target),
                        "source_body_sha256": sha(code), "relocations": relocations,
                        "comparison": {k: result[k] for k in
                                       ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                        "relocation_qualified")}})
        bodies += code
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
            "rustc": version, "build": BUILD, "bodies_sha256": sha(bodies),
            "sources": {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "records": records}, bodies


def check(doc, bodies, node):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(sha(bodies) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "source digests")
    require(node.locations() == LOCATIONS, "panic locations")
    require(len(doc["records"]) == len(TARGETS), "record count")
    for row, (start, end, expected) in zip(doc["records"], TARGETS):
        require((row["start"], row["end"]) == (start, end) and node.fdes.get(start) == end, "FDE bounds")
        require(SYMBOL in row["symbol"], "claimed symbol")
        target = node.read(start, end - start)
        code = bodies[row["source_offset"]:row["source_offset"] + end - start]
        require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
        result = compare(code, target, row["relocations"])
        require(result["relocation_qualified"], f"{start:#x}: bytes differ outside relocations")
        require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
        linked = [start + r["offset"] - r["addend"]
                  + struct.unpack_from("<i", target, r["offset"])[0] for r in row["relocations"]]
        require(linked == expected, f"{start:#x}: relocation destinations {[hex(x) for x in linked]}")


def controls(doc, bodies, node):
    def flipped(position):
        return bodies[:position] + bytes([bodies[position] ^ 1]) + bodies[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, bodies

    def corrupt_rehashed():
        bad, data = copy.deepcopy(doc), flipped(0x1A)
        bad["bodies_sha256"] = sha(data)
        bad["records"][0]["source_body_sha256"] = sha(data[:521])
        return bad, data

    def swapped():
        bad = copy.deepcopy(doc)
        a, b = bad["records"]
        for key in ("source_offset", "source_body_sha256", "relocations"):
            a[key], b[key] = b[key], a[key]
        return bad, bodies

    cases = {
        "target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, flipped(0)),
        "rehashed instruction change": corrupt_rehashed(),
        "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
        "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=3)),
        "shortened extent": edit(lambda d: d["records"][1].update(end=0x273BF28)),
        "swapped list offset": swapped(),
    }
    for name, (bad, data) in cases.items():
        try:
            check(bad, data, node)
        except ValueError:
            print("rejected:", name)
        else:
            raise SystemExit("negative control accepted: " + name)
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-1")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    bodies = (HERE / "bodies.bin").read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), "rebuild differs from the record")
        print("rebuild: identical bodies and records")
    if args.self_test:
        print(f"{controls(doc, bodies, node)} negative controls rejected")
    rows = [r["comparison"] for r in doc["records"]]
    print(f"PASS: {len(rows)} FDEs, {sum(r['bytes'] for r in rows)} B compared, "
          f"{sum(r['raw_equal_bytes'] for r in rows)} raw-equal, "
          f"{sum(r['relocation_bytes'] for r in rows)} relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
