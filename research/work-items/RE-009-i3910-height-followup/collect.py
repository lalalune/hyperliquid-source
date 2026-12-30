"""Read the real compiler objects and linked addresses before any disjoint placement."""
import json
from pathlib import Path
import re
import sys

from place import HERE, SHA, STARTS, HELPERS, digest, place, previous, refs, require, score, stripped, verify
from capture import Executable, load_objects


def read(folder, target):
    members = folder / "objects"
    requested = [int(a, 16) for a in STARTS + HELPERS]
    rows = refs.windows(members, target, requested, refs.placer.library())
    rows.sort(key=lambda r: requested.index(int(r["start"], 16)))
    objects = load_objects(members)
    exe = Executable(folder/"rows.so")
    unlinked, linked, info = bytearray(), bytearray(), []
    for r in rows:
        del r["body"]  # The historical classifier's target-derived placement is inadmissible here.
        r["harness"] = HERE.name
        for f in r["fields"]:
            c = f["compiled"]
            if "location" in c:
                text = re.sub(r".*/registry/src/[^/]+/", "registry/", c["location"][0])
                c["location"][0] = re.sub(r".*/vendor/", "./vendor/", text)
        verify.check(target, r)
        i, obj, raw = exe.read(r, objects, 0)
        i["offset"] = len(unlinked)
        unlinked.extend(obj)
        linked.extend(raw)
        info.append(i)
        print("function", r["start"], hex(i["start"]), r["bytes"], score(r), "/", len(r["fields"]))
    require(tuple(r["start"] for r in rows[:2]) == STARTS, "both full stores must match")
    return rows, dict(sha256=exe.digest, matches=info), bytes(unlinked), bytes(linked)


def main():
    target = refs.Target()
    require(digest(target.elf.data) == SHA, "wrong node")
    src, dst = map(Path, sys.argv[1:3])
    rows, links, raw, linked = read(src, target)
    if len(sys.argv) > 3:
        require(sys.argv[3] in ("original", "byte"), "unknown control")
        print(sys.argv[3], verify.summary(rows[:2]))
        for r in rows:
            for f in r["fields"]:
                if f["class"] not in refs.SAME:
                    print("unresolved", r["start"], hex(f["offset"]), f["to"], f["compiled"].get("size"))
        (dst/(sys.argv[3]+".json")).write_text(json.dumps(rows, separators=(",", ":"))+"\n", encoding="utf-8")
        return
    print("before", verify.summary(previous()))
    print("after", verify.summary(rows[:2]))
    dst.mkdir()
    for file, data in (("records", rows[:2]), ("children", rows[2:]), ("links", links)):
        (dst/(file+".json")).write_text(json.dumps(data, separators=(",", ":"))+"\n", encoding="utf-8")
    (dst/"object.bin").write_bytes(raw)
    (dst/"linked.bin").write_bytes(linked)
    hypotheses, result = place(target, stripped(rows[:2]), links["matches"][:2], raw)
    (dst/"predictions.json").write_text(json.dumps(hypotheses, indent=1)+"\n", encoding="utf-8")
    (dst/"placed.bin").write_bytes(result)
    print("withheld", len(result), digest(result))


if __name__ == "__main__":
    main()
