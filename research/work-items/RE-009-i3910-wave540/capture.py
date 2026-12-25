"""Extract the disjoint CGU1 call graph from the pinned decode-full ET_REL build."""
import argparse
from pathlib import Path

from inputs import u, sha, check, encode

SECTIONS = {24: "standalone", 48: "optional", 61: "systems", 73: "logs", 90: "system",
            96: "tx_local", 100: "receipt", 239: "binary", 242: "array",
            254: "receipts_array", 260: "transactions", 263: "logs_binary", 266: "logs_array"}


def extract(directory):
    paths = sorted(directory.glob("decode_reference-*.admission-*.rcgu.o.rcgu.o"))
    check(len(paths) == 5, "five post-ThinLTO admission objects")
    output = {"objects": {f.name: sha(f.read_bytes()) for f in paths}, "sections": {}}
    path, = [f for f in paths if f.name.endswith("-cgu.1.rcgu.o.rcgu.o")]
    obj = u.Object(path.read_bytes())
    output["object"] = path.name
    for names, i, offset, size in obj.functions():
        if i not in SECTIONS:
            continue
        name, = names
        check(offset == 0, "complete function section")
        raw = obj.body(i, offset, size)[0]
        fields = [[k, kind, add, obj.symbol(sym)]
                  for k, (kind, sym, add) in sorted(obj.relocations(i).items())]
        frame = obj.frame(i, offset)
        output["sections"][SECTIONS[i]] = dict(
            name=name, section=i, raw=raw.hex(), sha256=sha(raw), fields=fields,
            unwind={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()
                    if k in ("range", "personality", "cie", "cfa", "lsda", "types")})
    check(len(output["sections"]) == len(SECTIONS), "selected sections")
    return output


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("deps", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    data = encode(extract(args.deps))
    args.output.write_bytes(data)
    print("PASS", len(SECTIONS), "compiler sections", sha(data))
