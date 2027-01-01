"""RE-001 #3914. Verify the joint six-unit build and the original drop mismatch."""
import argparse
import json
from pathlib import Path

from cleanup import HERE, analyse, compare, digest, m, require, trees


def negative(node, path, fields):
    img = m.Image(path)
    control = json.loads((trees.HERE / "allocator.json").read_text())
    require(digest(img.elf.get_section_by_name(".text").data()) == control["text_sha256"], "control link")
    entry, = [va for x, va, _ in control["previous"] if x == 0x3ec7f10]
    dests = [m.dest(img.read(entry, 1030), entry, off) for off in (991, 1012)]
    require(dests[0] == dests[1], "control drop alias")
    va = dests[0]
    img.extent(va, 849)
    a = node.read(0x392ffe0, 849)
    b = img.read(va, 849)
    require([i for i, _, _ in m.references(b, va)] == [f["offset"] for f in fields], "control sites")
    # Only identify differences outside the same field positions. No
    # positive destination claim for this mismatching configuration.
    q = compare(b, a, fields)
    require(not q["relocation_qualified"] and len(q["non_relocation_difference_offsets"]) == 14,
            "reassess control")
    return dict(text_sha256=control["text_sha256"], entry=entry, linked=va, compiled_hex=b.hex(),
                comparison=q)


def check(node, root):
    path = root / "release/pending_prune"
    result = analyse(node, path, False, ranged=True)
    rows = result["parent"].pop("insertions")
    drop, = [r for r in result["bodies"] if r["target"] == 0x392ffe0]
    result["control"] = negative(node, root / "control", drop["fields"])
    result["target_sha256"] = trees.SHA
    img = m.Image(path)
    raw = bytearray()
    summary = []
    seen = set()
    for r in rows + result["bodies"]:
        x = r.get("start", r.get("target"))
        y = r["linked"]
        q = r["comparison"]
        data = img.read(y, q["bytes"])
        require(q["relocation_qualified"] and q["equal_non_relocation_bytes"] == q["non_relocation_bytes"],
                "unqualified body")
        summary.append(dict(target=x, linked=y, compiled_sha256=digest(data), offset=len(raw),
                            size=len(data), raw=q["raw_equal_bytes"], outside=q["non_relocation_bytes"],
                            sites=[(f["offset"], f["type"], f["target"], f["linked"]) for f in r["fields"]],
                            rejected=r["rejected"], duplicate=x in seen))
        raw.extend(data)
        if x in seen:
            require(x == 0x43bd550 and y != next(t["linked"] for t in summary if t["target"] == x),
                    "unexpected twin")
        seen.add(x)
    require(len(seen) == 30 and len(summary) == 31, "distinct count")
    result["summary"] = summary
    return result, bytes(raw)


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("directory", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    node = m.Image(m.ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "node")
    first, second = [check(node, args.directory / d) for d in ("first", "second")]
    require(first == second, "paired build drift")
    result, raw = first
    print("node #115", trees.SHA)
    print("6 CGUs, two links", result["text_sha256"], "retains", result["retain_sizes"])
    print("0x3be7fc0 1684 vs 1652, unmatched, 31 fields, 15 routes, changed stack, 3 mutations rejected")
    negative = result["control"]["comparison"]
    print("16-unit control 0x392ffe0", negative["raw_equal_bytes"], "/ 849 raw, non-field differences",
          negative["non_relocation_difference_offsets"])
    rows = result["summary"]
    for r in rows:
        print(hex(r["target"]), hex(r["linked"]), r["raw"], "/", r["size"], "raw", r["outside"],
              "outside", len(r["sites"]), "fields", r["rejected"], "rejected",
              "duplicate" if r["duplicate"] else "counted")
    unique = [r for r in rows if not r["duplicate"]]
    print(len(unique), "distinct targets", {k: sum(r[k] for r in unique) for k in ("size", "raw", "outside")})
    for name, data in (("joint.bin", raw), ("joint.json", (json.dumps(result, indent=2)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "drift " + name)


if __name__ == "__main__":
    main()
