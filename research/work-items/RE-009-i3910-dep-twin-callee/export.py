#!/usr/bin/env python3
"""Export the actual Rust relocatable functions and unwind tables offline."""
import argparse
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from unwind_compare_115 import Object, require
from placement import unique


def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True, default=bytes.hex) + "\n").encode()


def functions(directory):
    blobs, rows = {}, []
    for path in sorted(directory.glob("*.o")):
        obj = Object(path.read_bytes())
        for name, kind, section, base, size in obj.syms:
            if section and kind == 1 and obj.text(name):
                blobs.setdefault(obj.text(name), []).append(obj.section(section)[base:base + size])
        for names, i, pos, n in obj.functions():
            fields = [[off - pos, k, add, obj.symbol(sym)]
                      for off, (k, sym, add) in sorted(obj.relocations(i).items()) if pos <= off < pos + n]
            raw = obj.section(i)[pos:pos + n]
            rows.append(dict(symbol=names[0], raw=raw.hex(), fields=fields, frame=obj.frame(i, pos)))
    return rows, blobs


def export(build):
    rows, data = functions(build / "objects")
    controls, _ = functions(build / "control")
    subject = unique((f for f in rows if f["symbol"] == "directory_rows"), "collector")
    wrapper = unique((f for f in rows if f["symbol"] == "from_iter"), "comparison entry")
    other = unique((f for f in controls if f["symbol"] == "via_chain"), "same-size control")

    def called(f, i):
        name = f["fields"][i][3]
        return unique((x for x in rows if x["symbol"] == name), name)

    sibling = called(wrapper, 0)
    display, drop = (called(subject, i) for i in (1, 7))
    require("SpecFromIter" in sibling["symbol"], "expected stdlib collector")
    require("6String" in display["symbol"] and "Display" in display["symbol"], "String formatter")
    require("drop_in_place" in drop["symbol"] and "OwnedDbDir" in drop["symbol"], "directory Vec release")
    literal = unique(data[subject["fields"][3][3]], "format template")
    require(literal == b"\xc0\x01/\xc0\x00", "format template")
    for i in (1, 7):
        child = called(sibling, i)
        current = called(subject, i)
        require((current["raw"], current["fields"]) == (child["raw"], child["fields"]), "helper copies")
    return dict(collector=subject, from_iter=sibling, display=display, drop=drop,
                control=other, template=literal.hex())


def normalize(obj):
    """Crate, symbol and private LLVM hashes depend on the build path."""
    def name(s):
        s = re.sub(r"17h[0-9a-f]{16}E", "17h#E", s)
        s = re.sub(r"\.llvm\.[0-9]+", ".llvm.#", s)
        return re.sub(r"anon\.[0-9a-f]{32}", "anon.#", s)
    out = json.loads(encode(obj))
    for k, f in out.items():
        if k == "template":
            continue
        f["symbol"] = name(f["symbol"])
        for field in f["fields"]:
            field[3] = name(field[3])
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--save", type=Path)
    args = parser.parse_args()
    data = export(args.build)
    if args.save:
        with args.save.open("xb") as dest:
            dest.write(encode(data))
    else:
        stored = json.loads((HERE / "compiler.json").read_bytes())
        require(normalize(data) == normalize(stored), "compiler output drift")
    for name, row in data.items():
        if name != "template":
            print(f"{name}: {len(row['raw']) // 2} bytes, {len(row['fields'])} RELA fields")
