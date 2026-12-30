"""Inspect a single real link per profile, selecting local cleanup copies by caller relocation."""
import copy
from pathlib import Path
import json
import re
import sys

ROOT = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/"RE-009-i3910-index-reference"))
from replay import SHA, refs, digest, require, score, verify
from capture import Executable, load_objects, resolve_object

STORE = 0x5828a30
CHILDREN = [0x51eb190, 0x1629690, 0x57e3180, 0x58287c0, 0x5af60d0, 0x4e3a980,
            0x57e1970, 0x57c48f0, 0x5c842e0, 0x141e264, 0x1680cab]


def read(src, mode, t):
    folder = src/"objects"
    rows = refs.windows(folder, t, [STORE]+(CHILDREN if mode == "fixed" else []), refs.placer.library())
    for r in rows:
        del r["body"]   # Historical classifier output contains observed operand values.
        r["harness"] = HERE.name+"/"+mode
        for f in r["fields"]:
            c = f["compiled"]
            if "location" in c:
                s = re.sub(r".*/registry/src/[^/]+/", "registry/", c["location"][0])
                c["location"][0] = re.sub(r".*/vendor/", "./vendor/", s)
        verify.check(t, r)
    obj = load_objects(folder)
    exe = Executable(src/"block.so")
    root, = [r for r in rows if r["start"] == hex(STORE)]
    parent, code, text = exe.read(root, obj, 0)
    parent["offset"] = 0
    links = dict(sha256=exe.digest, matches=[parent])
    print(mode, exe.digest, verify.summary([root]))
    for f in root["fields"]:
        if f["class"] not in refs.SAME:
            print("mismatch", hex(f["offset"]), f["to"], f["compiled"]["size"])
    if mode != "fixed":
        return [root], links, code, text

    selected = [root]
    for start in CHILDREN:
        symbols = {(f["compiled"]["function"], f["compiled"]["sha256"])
                   for f in root["fields"] if f["to"] == hex(start)}
        require(len(symbols) == 1, "called symbol")
        group = [r for r in rows if r["start"] == hex(start) and (r["symbol"], r["sha256"]) in symbols]
        require(group and all(g == group[0] for g in group), "conflicting child records")
        r = group[0]
        calls = [rel for rel, f in zip(parent["fields"], root["fields"], strict=True) if f["to"] == r["start"]]
        addr, = {rel["function"][0] for rel in calls}
        copies = [resolve_object(r, obj, n)[2] for n in range(len(group))]
        if len(copies) > 1:
            require(start in (0x57e3180, 0x57e1970) and
                    all(rel["object_symbol"].startswith(".text.") for rel in calls),
                    "duplicate with no local relocation")
            ordinal, = [i for i, record in enumerate(copies) if record["object"] == parent["object"]]
        else:
            ordinal = 0
        key = copies[ordinal]["symbol"], r["bytes"]
        require(exe.funcs[key].count(addr) == 1, "missing linked definition")
        # ELF local symbols can have duplicate (name, size). Restrict the lookup to the address
        # already demonstrated by the inspection link. The ET_REL reader still checks every byte.
        lookup = copy.copy(exe)
        lookup.funcs = {key: [addr]}
        item, more, raw = lookup.read(r, obj, ordinal)
        item["offset"] = len(code)
        item["copies"] = sorted(exe.funcs[key])
        if start == 0x57e3180:
            item["other_sizes"] = sorted([n, a] for (symbol, n), addresses in exe.funcs.items()
                                         if refs.plain(symbol) == r["symbol"] and n != r["bytes"]
                                         for a in addresses)
        links["matches"].append(item)
        code += more
        text += raw
        selected.append(r)
        print("child", hex(start), hex(addr), len(copies), score(r), "/", len(r["fields"]))
    return selected, links, code, text


def main():
    t = refs.Target()
    require(digest(t.elf.data) == SHA, "artifact mismatch")
    src, dst = map(Path, sys.argv[1:])
    dst.mkdir()

    def save(name, data):
        (dst/(name+".json")).write_text(json.dumps(data, separators=(",", ":"))+"\n", encoding="utf-8")

    modes = ["fixed", "generic", "original"]
    for mode in modes:
        rows, info, obj, raw = read(src/mode, mode, t)
        if mode == "fixed":
            save("records", rows[:1])
            save("children", rows[1:])
            save("links", info)
            (dst/"object.bin").write_bytes(obj)
            (dst/"linked.bin").write_bytes(raw)
            from place import predict
            rules, body = predict(t, rows[0], obj[:rows[0]["bytes"]])
            save("predictions", rules)
            (dst/"placed.bin").write_bytes(body)
            print("predicted", len(body), digest(body))
        else:
            save(mode, dict(records=rows, link=info, object=obj.hex(), linked=raw.hex()))


if __name__ == "__main__":
    main()
