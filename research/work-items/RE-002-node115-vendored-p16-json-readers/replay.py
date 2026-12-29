"""RE-002 #3929. Match further derived JSON struct readers of #115, with the method of the first packet."""
from collections import defaultdict
from pathlib import Path
import argparse
import importlib.util
import json
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "struct_readers", HERE.parent / "RE-002-node115-elf-json-struct-readers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest, SHA, READER = base.require, base.digest, base.SHA, base.READER

def stated(role):
    """The #115 address of an instance: its module, or the last parameter of a generic struct."""
    m = re.search(r"::deserialize_struct::<<at_([0-9a-f]+)::", role)
    if m:
        return int(m[1], 16)
    m = re.search(r"::__Visitor<.*, (\d+): u32>>$", role)
    return int(m[1]) if m else None


def readers(role):
    """The address in the name of the stand-in that reads a field."""
    m = re.match(r"<PhantomData<Read<.*, (\d+): u32>> as DeserializeSeed>::deserialize", role)
    return int(m[1]) if m else None


def place_names(models):
    """The functions that write the names of structs, by role."""
    out = defaultdict(list)
    for m in models:
        if not m["role"].startswith(READER):
            out[m["role"]].append(m)
    return out


def extract(directory, wanted):
    rows = list(base.Objects(directory / "objects").functions())
    for m in rows:
        for f in m["fields"]:
            # The first packet only shortens paths directly below src. Here the crate version is kept.
            if "location" in f and isinstance(f["location"], list):
                f["location"][0] = re.sub(r"^/.*/([^/]+/src/.+)$", r"\1", f["location"][0])
    out = [m for m in rows if m["role"].startswith(READER) and stated(m["role"]) in wanted]
    named = {r for m in out for r in base.names_of(m)}
    out += [m for m in rows if m["role"] in named]
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    require({stated(m["role"]) for m in out} - {None} == wanted, "every function is built")
    distinct = {json.dumps(m, sort_keys=True): m for m in out}
    return [distinct[k] for k in sorted(distinct)]


def replay(models):
    image, naming = base.Image(), place_names(models)
    records, callee = [], defaultdict(set)
    for i, m in enumerate(models):
        if not m["role"].startswith(READER):
            continue
        start, size = stated(m["role"]), len(m["body"])//2
        require(image.fdes.get(start) == start + size, f"extent of {start:#x}")
        code = image.read(start, size, ".text")
        edges = base.match(m, code, start, image)
        require(edges is not None, f"code at {start:#x}")
        titles = set()
        for role, dest in edges:
            callee[role].add(dest)
            require(readers(role) in (None, dest), f"reader of a field of {start:#x}")
            if role in base.names_of(m):
                text = image.read(dest, image.fdes[dest]-dest, ".text")
                titles |= {base.text_of(n) for n in naming[role] if base.match(n, text, dest, image) is not None}
        require(len(titles) == 1, f"name written at {start:#x}")
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        body = bytes.fromhex(m["body"])
        records.append(dict(start=start, end=start+size, sha256=digest(code), model=i, title=titles.pop(),
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size-len(fixed)))
    return dict(target_sha256=SHA, models=models, records=sorted(records, key=lambda r: r["start"]),
                calls=[dict(role=r, targets=sorted(v)) for r, v in sorted(callee.items())])


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    wanted = {int(x, 16) for x in (HERE / "functions.txt").read_text(encoding="utf-8").split()}
    if args.builds:
        compiled = extract(args.builds[0], wanted)
        for build in args.builds[1:]:
            require(extract(build, wanted) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(proof["models"]),
            "packet drift")
    rows = proof["records"]
    require({r["start"] for r in rows} == wanted, "function list")
    print(HERE.name, SHA, "builds", len(args.builds))
    print("records", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows),
          "outside relocations", sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows))
    for r in rows:
        print(hex(r["start"]), r["end"]-r["start"], r["title"])
    print("called functions", len(proof["calls"]), "with one target", sum(len(c["targets"]) == 1 for c in proof["calls"]))
    for c in proof["calls"]:
        if len(c["targets"]) > 1:
            print("  several targets:", c["role"], [hex(t) for t in c["targets"]])


if __name__ == "__main__":
    main()
