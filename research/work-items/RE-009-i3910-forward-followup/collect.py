#!/usr/bin/env python3
"""Extract a complete caller and the separate release controls from retained objects."""
import argparse
import json
import re
from pathlib import Path

from evidence import linked as check_link
from extract import FORWARD, TARGET, archive, blind, digest, link, projections, refs, require, verify

HERE = Path(__file__).resolve().parent


def one(path, target, library):
    rows = refs.windows(path/"objects", target, {FORWARD}, library)
    row, = rows
    row.pop("body")
    row["harness"] = "forward-followup-" + path.name
    require(row["symbol"] == "route", "expected complete forwarder")
    verify.check(target, row)
    print(path.name, "passing", sum(f["class"] in refs.SAME for f in row["fields"]), "of", len(row["fields"]),
          "release", next(f["compiled"]["size"] for f in row["fields"] if f["offset"] == 388))
    return row


def capture(folder, controls):
    target = refs.Target()
    require(digest(target.elf.data) == TARGET, "node identity")
    library = refs.placer.library()
    plans = []
    main = folder/"both"
    for fill in (0xcc, 0):
        withheld = blind(target.elf, fill)
        plan, = [r for r in projections(main/"objects", withheld, library) if int(r["start"], 16) == FORWARD]
        print(f"fill {fill:02x}", plan["symbol"], [len(f["candidates"]) for f in plan["fields"]])
        plans.append(plan)
        if not fill:
            obj = archive(main, withheld, library)
            print("object members", obj["members"], "route", obj["sha256"])
        del withheld
    require(plans[0] == plans[1], "predictions changed with the hidden displacements")
    require(plans[0]["compiler"] == obj["body"], "caller identity")
    linked = link(main/"route.so", obj)
    check_link(obj, linked)
    print("link", linked["sha256"], "route", linked["start"])
    result = {"compiler": obj, "links": linked, "proposals": plans[0],
              "records": [one(main, target, library)]}
    if controls:
        result["controls"] = [one(folder/s, target, library) for s in ("typed", "iterator", "batch")]
    return result


def portable(name, source):
    # Extraction has already checked the *actual* symbols, sizes and
    # destinations of this specific link. Cross-check the code and relocation
    # identities separately when the build directory changes crate hashes.
    obj = json.loads(source)
    if name == "compiler":
        del obj["route_object"]
    if name == "links":
        obj = [{k: row[k] for k in ("kind", "offset", "symbol", "dynamic", "import") if k in row}
               | {"copies": len(row.get("copies", []))} for row in obj["links"]]
    blob = json.dumps(obj, sort_keys=True)
    blob = re.sub(r"Cs[a-zA-Z0-9]+_", "Cs_", blob)
    blob = re.sub(r"\.llvm\.[0-9]+", ".llvm.id", blob)
    blob = re.sub(r"anon\.[a-f0-9]{32}", "anon.id", blob)
    return re.sub(r"17h[a-f0-9]{16}E", "17h_E", blob)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("build", type=Path)
    p.add_argument("--controls", action="store_true")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true")
    mode.add_argument("--portable", action="store_true", help="allow crate IDs and LLD layout to vary")
    args = p.parse_args()
    for name, result in capture(args.build, args.controls).items():
        path = HERE/(name+".json")
        blob = json.dumps(result, indent=2, sort_keys=True)+"\n"
        if args.record:
            path.write_text(blob, encoding="utf-8")
        base = path.read_text(encoding="utf-8")
        if base != blob:
            require(args.portable and portable(name, base) == portable(name, blob), "changed extraction " + name)
        print(name, digest(blob.encode()), "exact" if base == blob else "portable")


if __name__ == "__main__":
    main()
