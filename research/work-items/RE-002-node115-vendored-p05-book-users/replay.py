"""RE-002 #11389. Compare the serde_json SeqAccess::next_element_seed of (User, BookUserState<M>) at 0x1dc08c0
(PerpMarket) and 0x1dd3330 (SpotMarket) with the RE-011 bridge2 JSON harness, using the matcher of
RE-002-node115-elf-json-struct-readers. Both differ from #115 in exactly one byte outside relocation fields
(MISMATCH); the matcher resolves the call and data fields on a copy of the body whose MISMATCH bytes are
taken from #115, and the differing bytes are recorded, never hidden.

replay.py                    check records.json and bodies.bin against the capture
replay.py BUILD BUILD2       extract from two builds of build.sh (they must agree) and check
replay.py BUILD BUILD2 --write    also rewrite records.json and bodies.bin
replay.py --size BUILD       print the size and mismatch count of the two functions in one build (controls)
"""
from pathlib import Path
import argparse
import importlib.util
import json

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "struct_readers", HERE.parent / "RE-002-node115-elf-json-struct-readers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest, SHA = base.require, base.digest, base.SHA

ROLE = "<SeqAccess<StrRead> as SeqAccess>::next_element_seed::<PhantomData<(User, BookUserState<{}>)>>"
WANTED = {ROLE.format("PerpMarket"): 0x1dc08c0, ROLE.format("SpotMarket"): 0x1dd3330}
MISMATCH = [0x423]
CALLS = {
    0x1dc08c0: {"<BookUserState<PerpMarket> as From<UserStateSerde<PerpMarket>>>::from": 0x2399bb0,
                "drop_in_place::<BookUserState<PerpMarket>>": 0x1d944c0,
                "drop_in_place::<Result<(User, BookUserState<PerpMarket>), Error>>": 0x1da1ce0},
    0x1dd3330: {"<BookUserState<SpotMarket> as From<UserStateSerde<SpotMarket>>>::from": 0x2399cf0,
                "drop_in_place::<BookUserState<SpotMarket>>": 0x1d94590,
                "drop_in_place::<Result<(User, BookUserState<SpotMarket>), Error>>": 0x1da1d40},
}
READERS = {0x1dc08c0: 0x1ea4410, 0x1dd3330: 0x1f3ff10}


def extract(directory):
    rows = list(base.Objects(directory / "objects").functions())
    out = [m for m in rows if m["role"] in WANTED]
    require(sorted(m["role"] for m in out) == sorted(WANTED), "every function is built once")
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return sorted(out, key=lambda m: WANTED[m["role"]])


def outside(m, code):
    fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
    body = bytes.fromhex(m["body"])
    return fixed, [i for i in range(len(body)) if i not in fixed and (i >= len(code) or code[i] != body[i])]


def replay(models):
    image = base.Image()
    records = []
    for i, m in enumerate(models):
        start, size = WANTED[m["role"]], len(m["body"]) // 2
        require(image.fdes.get(start) == start + size, f"extent of {start:#x}")
        code = image.read(start, size, ".text")
        fixed, bad = outside(m, code)
        require(bad == MISMATCH, f"mismatch outside relocations at {start:#x}: {[hex(b) for b in bad]}")
        probe = bytearray.fromhex(m["body"])
        for b in bad:
            probe[b] = code[b]
        edges = base.match(dict(m, body=probe.hex()), code, start, image)
        require(edges is not None, f"fields at {start:#x}")
        calls = {}
        for role, dest in edges:
            require(calls.setdefault(role, dest) == dest, f"one target for {role}")
        require(sum(1 for role, dest in calls.items() if dest == READERS[start] and "UserStateSerde" in role) == 1,
                f"UserStateSerde reader of {start:#x}")
        for role, dest in CALLS[start].items():
            require(calls.get(role) == dest, f"call of {role}")
        body = bytes.fromhex(m["body"])
        records.append(dict(start=start, end=start + size, sha256=digest(code), model=i, role=m["role"],
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size - len(fixed),
                            mismatch_outside=[dict(offset=b, ours=body[b], node115=code[b]) for b in bad],
                            calls=[dict(role=r, target=t) for r, t in sorted(calls.items())]))
    return dict(target_sha256=SHA, models=models, records=records)


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def sizes(build):
    image = base.Image()
    for m in base.Objects(build / "objects").functions():
        if m["role"] in WANTED:
            start = WANTED[m["role"]]
            n = len(m["body"]) // 2
            _, bad = outside(m, image.read(start, n, ".text"))
            print(hex(start), "built size", n, "#115 size", image.fdes[start] - start, "mismatch outside fields", len(bad))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--size", action="store_true")
    args = parser.parse_args()
    if args.size:
        return sizes(args.builds[0])
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(proof["models"]),
            "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    for r in proof["records"]:
        print(hex(r["start"]), r["end"] - r["start"], "outside relocations", r["outside"], "raw equal", r["raw_equal"],
              "differing outside relocations", [(hex(x["offset"]), hex(x["ours"]), hex(x["node115"])) for x in r["mismatch_outside"]],
              "called functions", len(r["calls"]), r["role"])


if __name__ == "__main__":
    main()
