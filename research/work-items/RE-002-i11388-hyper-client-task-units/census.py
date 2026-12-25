#!/usr/bin/env python3
"""Relocation-qualified comparison of the four rebuilt functions with node #115.

census.py --generate WORK   write bodies.bin and census.json from the three builds of harness/build.sh
census.py                   verify the committed packet against the pinned binary
census.py --self-test       also reject changed copies of the records

The matcher is the one of RE-002-i3922-hyper-fork-cg17-extras, without any added rule.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
_spec = importlib.util.spec_from_file_location(
    "hftask_match", ROOT / "research/work-items/RE-002-i3922-hyper-fork-cg17-extras/match.py")
match = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(match)
CONF = json.loads((HERE / "packet.json").read_text())
WINDOW_PREFIX = CONF["window_prefix"]
BUILDS = ("poll-loop", "client-task", "idle-task")
DROP_SLOW, ERASE, IDLE_POLL = 0x15C2FC0, 0x16D66A0, 0x1723760


def generate(work):
    t = match.Target()
    sizes = match.candidates(CONF, t)
    best, refused = {}, {}
    for name in BUILDS:
        objects = [match.Object(p) for p in sorted((work / name / "deps").glob("*.rcgu.o"))
                   if p.open("rb").read(4) == b"\x7fELF"]
        for o in objects:
            o.build = name
        match.scan(CONF, t, sizes, objects, match.Follow(t, objects), best, refused)
    match.write(HERE, CONF, t, best, refused)


def labels():
    rows = {}
    for p in [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]:
        for w in json.loads(p.read_text()).get("windows", []):
            if w.get("target") == "node115":
                rows.setdefault(w["start"], w["label"])
    return rows


def verify():
    t = match.Target()
    doc = match.verify(HERE, t)
    assert {hex(r["start"]) for r in doc["records"]} == set(CONF["only"]) and not doc["refused"]
    names = labels()
    for r in doc["records"]:
        seen = set()
        for name, dest, status in r["references"]:
            if status == "callee-differs" and dest not in seen:
                seen.add(dest)
                print("%#x -> %s ours %s | window %s" % (r["start"], dest, name[:90], names.get(int(dest, 16), "none")[:110]))
        # The pool's last reference is dropped by a function that lies among those of the first consumer.
        if r["start"] == IDLE_POLL:
            refs = [d for _, d, _ in r["references"]]
            assert hex(DROP_SLOW) in refs and hex(ERASE) in refs
    match.report(doc)
    return t, doc


def self_test(t, doc):
    """Each changed copy must be refused by the comparison."""
    bodies = (HERE / "bodies.bin").read_bytes()
    count = 0
    for r in doc["records"]:
        src = bodies[r["source_offset"]:][:r["bytes"]]
        masked = {x["offset"] + i for x in r["relocations"] for i in range(-4, 4)}
        at = next(i for i in range(r["bytes"] // 2, r["bytes"]) if i not in masked)
        bad = src[:at] + bytes([src[at] ^ 1]) + src[at + 1:]
        tgt = t.read(r["start"], r["bytes"])
        assert match.compare(src, tgt, r["relocations"])["relocation_qualified"]
        assert not match.compare(bad, tgt, r["relocations"])["relocation_qualified"]
        fewer = copy.deepcopy(r["relocations"])
        gone = next(i for i, x in enumerate(fewer) if src[x["offset"]:x["offset"] + 4] != tgt[x["offset"]:x["offset"] + 4])
        del fewer[gone]
        assert not match.compare(src, tgt, fewer)["relocation_qualified"]
        other = t.read(r["start"] + 16, r["bytes"])
        assert not match.compare(src, other, r["relocations"])["relocation_qualified"]
        count += 3
    print("self-test: %d of %d changed copies refused" % (count, count))


def build_delta(records, bodies_sha, census_sha):
    return match.build_delta(CONF, HERE.relative_to(ROOT).as_posix(), records, bodies_sha, census_sha)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generate", type=Path)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate(args.generate.resolve())
    result = verify()
    if args.self_test:
        self_test(*result)
