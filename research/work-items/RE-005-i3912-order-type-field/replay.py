"""RE-005 #3912. Match the buffered field writer of `OrderTypeWire` of #115, for two error types."""
import argparse
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "vote_msgpack_serializers", HERE.parent / "RE-005-node115-vote-msgpack-serializers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
readers, require, digest, SHA = base.readers, base.require, base.digest, base.SHA
ROLE = "<SerializeStruct<%s> as SerializeStruct>::serialize_field::<OrderTypeWire>"
JSON, RMP = "serde_json::Error", "rmp_serde::Error"
base.PLACES = PLACES = [(0x25120e0, "json", ROLE % JSON), (0x25125d0, "rmp", ROLE % RMP)]


class Objects(readers.Objects):
    """Names both error types in full. The reader calls each of them `Error`."""

    def role(self, f, s):
        full, role = self.names[self.name(f, s)], super().role(f, s)
        found = [n for n, path in ((JSON, "serde_json::error::Error"), (RMP, "rmp_serde::encode::Error")) if path in full]
        return re.sub(r"(?<=<)Error(?=>)", found[0], role) if len(found) == 1 else role


def extract(directory):
    out = []
    for _, kind, role in PLACES:
        objects = Objects(directory / kind / "objects")
        rows = list(objects.functions())
        m, = [m for m in rows if m["role"] == role]
        require(not any("unread" in f for f in m["fields"]), "every constant is read")
        called = {f["role"] for f in m["fields"] if "role" in f}
        sizes = {r: sorted({len(m["body"])//2 for m in rows if m["role"] == r}) for r in sorted(called)}
        out.append(dict(m, kind=kind, copies={}, **base.tables(objects, role),
                        callee_sizes={r: n for r, n in sizes.items() if n}))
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
