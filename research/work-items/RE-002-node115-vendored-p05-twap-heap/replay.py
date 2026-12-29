"""RE-002 #11389. Match the JSON reader of BinaryHeap<Reverse<TwapHeapKey>> at 0x1e2ebc0 with the matcher of
RE-002-node115-elf-json-struct-readers (code outside relocation fields equal, constants and calls read from #115).

replay.py                 check records.json and bodies.bin against the capture
replay.py BUILD BUILD2    extract from two builds of build.sh (they must agree) and check
replay.py BUILD BUILD2 --write    also rewrite records.json and bodies.bin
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

HEAP = "<BinaryHeap<_> as Deserialize>::SeqVisitor<Reverse<at_1f62ed0::TwapHeapKey>>"
WANTED = {f"<&mut Deserializer<StrRead> as Deserializer>::deserialize_seq::<{HEAP}>": 0x1e2ebc0}
CALLS = {
    "<&mut Deserializer<StrRead> as Deserializer>::deserialize_struct::<<at_1f62ed0::TwapHeapKey as Deserialize>::__Visitor>": 0x1f62ed0,
    "<BinaryHeap<Reverse<at_1f62ed0::TwapHeapKey>>>::push": 0x24b96e0,
}


def extract(directory):
    rows = list(base.Objects(directory / "first" / "objects").functions())
    out = [m for m in rows if m["role"] in WANTED]
    require(sorted(m["role"] for m in out) == sorted(WANTED), "every function is built once")
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return sorted(out, key=lambda m: m["role"])


def replay(models):
    image = base.Image()
    records, calls = [], {}
    for i, m in enumerate(models):
        start, size = WANTED[m["role"]], len(m["body"]) // 2
        require(image.fdes.get(start) == start + size, f"extent of {start:#x}")
        code = image.read(start, size, ".text")
        edges = base.match(m, code, start, image)
        require(edges is not None, f"code at {start:#x}")
        for role, dest in edges:
            require(calls.setdefault(role, dest) == dest, f"one target for {role}")
        fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
        body = bytes.fromhex(m["body"])
        records.append(dict(start=start, end=start + size, sha256=digest(code), model=i, role=m["role"],
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size - len(fixed)))
    for role, dest in CALLS.items():
        require(calls.get(role) == dest, f"call of {role}")
    return dict(target_sha256=SHA, models=models, records=records,
                calls=[dict(role=r, target=d) for r, d in sorted(calls.items())])


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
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
              r["role"])
    print("called functions", len(proof["calls"]))
    for role, dest in CALLS.items():
        print("  ", hex(dest), role)


if __name__ == "__main__":
    main()
