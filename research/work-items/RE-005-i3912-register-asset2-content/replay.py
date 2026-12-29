"""RE-005 #3912. Match the serializer of `RegisterAssetRequest2` into buffered fields of #115."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "vote_msgpack_serializers", HERE.parent / "RE-005-node115-vote-msgpack-serializers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
readers, require, digest, SHA = base.readers, base.require, base.digest, base.SHA
ROLE = "<RegisterAssetRequest2 as Serialize>::serialize::<ContentSerializer<Error>>"
base.PLACES = PLACES = [(0x46afc60, "content", ROLE)]


def extract(directory):
    objects = readers.Objects(directory / "objects")
    rows = list(objects.functions())
    m, = [m for m in rows if m["role"] == ROLE]
    sizes = {}
    for r in rows:
        sizes.setdefault(r["role"], set()).add(len(r["body"])//2)
    require(not any("unread" in f for f in m["fields"]), "every constant is read")
    called = {f["role"] for f in m["fields"] if "role" in f}
    return [dict(m, kind="content", copies=base.copies(objects, ROLE), **base.tables(objects, ROLE),
                 callee_sizes={r: sorted(sizes[r]) for r in sorted(called) if r in sizes})]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, body = HERE / "records.json", HERE / "body.bin"
    if args.builds:
        models = extract(args.builds[0])
        require(all(extract(b) == models for b in args.builds[1:]), "object drift")
    else:
        models = json.loads(records.read_bytes())["models"]
    proof = base.replay(models)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        body.write_bytes(bytes.fromhex(models[0]["body"]))
    require(json.loads(records.read_bytes()) == proof and body.read_bytes().hex() == models[0]["body"], "packet drift")
    r, = proof["records"]
    print(HERE.name, SHA, "builds", len(args.builds))
    print(f"{r['start']:#x} {r['end']-r['start']} bytes, {r['raw_equal']} equal before placement, "
          f"{r['outside']} outside relocations, all equal; LSDA and CFI equal")
    for c in proof["calls"]:
        print(f"{c['target']:#x} size {c['size']} compiled {c['compiled_sizes']} {c['role']}")


if __name__ == "__main__":
    main()
