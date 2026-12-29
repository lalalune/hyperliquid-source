"""RE-005 #3912. Match the untagged compact JSON serializer of `ValidatorL1VoteAction` of #115."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "vote_msgpack_serializers", HERE.parent / "RE-005-node115-vote-msgpack-serializers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
readers, require, digest, SHA = base.readers, base.require, base.digest, base.SHA
ROLE = "<ValidatorL1VoteAction as Serialize>::serialize::<&mut Serializer<&mut Vec<u8>>>"
base.PLACES = PLACES = [(0x290e590, "compact", ROLE)]


def extract(directory):
    """`actions` has the same enum with other text types, used here as a second user; ours is in module `vote`."""
    objects = readers.Objects(directory / "objects")
    rows = list(objects.functions())
    m, = [m for m in rows if m["role"] == ROLE and len(m["body"])//2 == 3634]
    sizes = {}
    for r in rows:
        sizes.setdefault(r["role"], set()).add(len(r["body"])//2)
    require(not any("unread" in f for f in m["fields"]), "every constant is read")
    called = {f["role"] for f in m["fields"] if "role" in f}
    unit = copy.copy(objects)
    unit.files = [f for f in objects.files for s in f["symbols"] if s["st_shndx"] != "SHN_UNDEF"
                  and s["st_info"]["type"] == "STT_FUNC" and "4vote" in s.name and objects.role(f, s) == ROLE]
    return [dict(m, kind="compact", copies={}, **base.tables(unit, ROLE),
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
          f"{r['outside']} outside relocations, all equal; CFI equal")
    for c in proof["calls"]:
        print(f"{c['target']:#x} size {c['size']} compiled {c['compiled_sizes']} {c['role']}")


if __name__ == "__main__":
    main()
