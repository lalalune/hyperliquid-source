"""RE-005 #3912. Match the untagged indented JSON serializers of `ValidatorL1VoteAction` of #115."""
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
ROLE = "<ValidatorL1VoteAction as Serialize>::serialize::<&mut Serializer<&mut Vec<u8>, PrettyFormatter>>"
base.PLACES = PLACES = [(0x290fc40, "first", ROLE), (0x46cf1e0, "second", ROLE)]


def extract(directory):
    out = []
    for start, kind, role in PLACES:
        objects = readers.Objects(directory / kind / "objects")
        rows = list(objects.functions())
        # `actions` has the same enum with other text types, used here as a second user; ours is in module `vote`.
        unit = copy.copy(objects)
        unit.files = [f for f in objects.files for s in f["symbols"] if s["st_shndx"] != "SHN_UNDEF"
                      and s["st_info"]["type"] == "STT_FUNC" and "4vote" in s.name and objects.role(f, s) == role]
        m, = [m for m in unit.functions() if m["role"] == role and len(m["body"])//2 == {"first": 4524, "second": 4744}[kind]]
        sizes = {}
        for r in rows:
            sizes.setdefault(r["role"], set()).add(len(r["body"])//2)
        require(not any("unread" in f for f in m["fields"]), "every constant is read")
        called = {f["role"] for f in m["fields"] if "role" in f}
        out.append(dict(m, kind=kind, copies={}, **base.tables(unit, role),
                        callee_sizes={r: sorted(sizes[r]) for r in sorted(called) if r in sizes}))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        models = extract(args.builds[0])
        require(all(extract(b) == models for b in args.builds[1:]), "object drift")
    else:
        models = json.loads(records.read_bytes())["models"]
    proof = base.replay(models)
    image = b"".join(bytes.fromhex(m["body"]) for m in models)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image)
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image, "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    for r in proof["records"]:
        print(f"{r['start']:#x} {r['end']-r['start']} bytes, {r['raw_equal']} equal before placement, "
              f"{r['outside']} outside relocations, all equal; {'LSDA and ' if r['lsda'] else ''}CFI equal")
    for c in proof["calls"]:
        print(f"{c['target']:#x} size {c['size']} compiled {c['compiled_sizes']} {c['role']}")


if __name__ == "__main__":
    main()
