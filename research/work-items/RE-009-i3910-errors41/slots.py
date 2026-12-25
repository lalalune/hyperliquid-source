"""Static iterator and tuple models. Retain both wrapper and ordinary-tuple outcomes."""
from pathlib import Path
import json
import sys
from capture import Object, digest, require, one


def capture(root):
    functions = {}
    for f in sorted(root.glob("libprobe.probe.*.o")):
        obj = Object(f.read_bytes())
        for names, i, offset, size in obj.functions():
            if not any(s in names[0] for s in ("IntoIter", "release_error", "release_row", "vec..Vec",
                                               "drop_in_place", "release")) or size <= 5:
                continue
            raw, fields = obj.body(i, offset, size)
            require(offset == 0 and len(obj.section(i)) == size and
                    all(width == 4 and raw[field:field+width] == bytes(4) for field, width in fields),
                    "ET_REL shape")
            function = dict(unit=f.name, digest=digest(obj.data), section=i, names=names, size=size,
                            body=raw.hex(), sha256=digest(raw), fields=[
                                dict(offset=k, kind=ty, symbol=obj.symbol(idx), addend=add)
                                for k, (ty, idx, add) in sorted(obj.relocations(i).items())],
                            frame={k: b.hex() if isinstance(b, bytes) else b
                                   for k, b in obj.frame(i, offset).items() if k != "start"})
            require([o for o, _ in fields] == [r["offset"] for r in function["fields"]], "all fields")
            for name in names:
                functions[name] = function

    def follow(parent, token):
        return functions[one(f["symbol"] for f in parent["fields"] if token in f["symbol"])]

    if root.name.startswith("slot-release-"):
        it = one(f for n, f in functions.items() if "IntoIter" in n)
        return dict(iterator=it, error=follow(it, "release_error"))
    outer = functions["release"]
    vector = follow(outer, "vec..Vec")
    return dict(wrapper=outer, vector=vector, row=follow(vector, "drop_in_place"
                                                      if root.name.startswith("ordinary") else "release_row"))


if __name__ == "__main__":
    root = Path(sys.argv[1])
    results = {}
    for prefix, count in (("slot-release", (2, 3)), ("slot-vector-release", (2, 3)), ("ordinary", (4, 5, 8))):
        for n in count:
            name = f"{prefix}-{n}"
            result = capture(root / name)
            results[name] = result
            print(name, {k: (v["size"], v["sha256"][:12]) for k, v in result.items()})
    data = (json.dumps(results, sort_keys=True, separators=(",", ":")) + "\n").encode()
    Path(sys.argv[2]).write_bytes(data)
    print("slots.json", digest(data))
