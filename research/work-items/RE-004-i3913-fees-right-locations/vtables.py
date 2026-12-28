#!/usr/bin/env python3
"""The four Debug vtables that 0x36ccc20 reaches: are their methods the ones the source compiles? (issue 3913)

Usage: vtables.py --objects DIR | --check
--objects takes the methods from the objects of debug-args and writes vtables.json. --check compares each with the function that the
vtable of node #115 names in its method slot. The f64 method lives in core, so only its symbol is compared, with the registered window.
"""
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fees_right_locations_census", HERE / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
engine, need = census.engine, census.need
START, SIZE = 0x36ccc20, 590
SLOTS = {68: "&Vec<f64>", 120: "f64", 157: "Discount", 201: "&f64"}


def collect(folder):
    objects = [census.base.Object(p) for p in sorted((folder / "debug-args").glob("*.o"))]
    functions = {y.name: (o, y) for o in objects for y in o.functions()}
    obj, me = next((o, y) for o, y in functions.values() if y["st_size"] == SIZE)
    rela, out = {r[0]: r for r in obj.rela[me["st_shndx"]]}, []
    for off, kind in SLOTS.items():
        _, _, addend, table = rela[me["st_value"] + off]
        _, _, shift, symbol = next(r for r in obj.rela[table["st_shndx"]] if r[0] == table["st_value"] + addend + 4 + 24)
        method = symbol.name or next(q.name for q in obj.functions() if (q["st_shndx"], q["st_value"]) == (symbol["st_shndx"], symbol["st_value"] + shift))
        need(method, "a method without a name")
        row = {"offset": off, "type": kind, "method": method}
        if method in functions:
            o, y = functions[method]
            row.update(body=o.section(y["st_shndx"])[y["st_value"]:y["st_value"] + y["st_size"]].hex(),
                       relocations=[{k: x[k] for k in ("offset", "width", "kind", "addend")} for x in o.fields(y)])
        out.append(row)
    (HERE / "vtables.json").write_text("[\n" + ",\n".join(map(json.dumps, out)) + "\n]\n", encoding="utf-8")


def check():
    image, bodies, refused = engine.Image(), 0, 0
    labels = {w["start"]: w["label"] for _, doc in engine.shards() for w in doc.get("windows", []) if w["target"] == "node115"}
    for r in json.loads((HERE / "vtables.json").read_text(encoding="utf-8")):
        at = START + r["offset"]
        method = image.relative(at + 4 + struct.unpack("<i", image.read(at, 4))[0] + 24)
        if "body" not in r:
            need(r["method"] and r["method"] in labels[method], "%#x is not %s" % (method, r["method"]))
            print("+%d %s: %#x is registered as %s" % (r["offset"], r["type"], method, r["method"]))
            continue
        body = bytes.fromhex(r["body"])
        need(image.starts[method] == len(body), "%#x has another length" % method)
        target, fields = image.read(method, len(body)), r["relocations"]
        need(engine.byte_progress.compare(body, target, fields)["relocation_qualified"], "%#x differs" % method)
        bodies += 1
        for i in set(range(len(body))) - {x["offset"] + n for x in fields for n in range(4)}:
            bad = bytearray(body)
            bad[i] ^= 1
            need(not engine.byte_progress.compare(bytes(bad), target, fields)["relocation_qualified"], "a changed byte passes")
            refused += 1
        print("+%d %s: %#x equals the compiled %s, %d bytes" % (r["offset"], r["type"], method, r["method"], len(body)))
    print("%d compiled methods equal #115 outside their relocation fields; %d changed bytes refused" % (bodies, refused))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--objects"]:
        collect(Path(sys.argv[2]))
    else:
        need(sys.argv[1:] == ["--check"], __doc__)
    check()
