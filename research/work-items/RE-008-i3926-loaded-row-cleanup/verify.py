#!/usr/bin/env python3
"""RE-008 #3926. Reproduce the pending consensus row release at 0x57dbf80."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compile_probe  # noqa: E402
import linked  # noqa: E402
import ownership  # noqa: E402
from linked import ROW, ROOT, digest, elf, require  # noqa: E402

HERE = Path(__file__).resolve().parent


def rebuild(target, control=True):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        flags = compile_probe.prepare(out)
        selected = compile_probe.link(out, flags)
        body, rows, gaps = linked.inspect(target, selected)
        compile_probe.exercise(out, flags)
        other = linked.negative(target, compile_probe.link(out, flags, True)) if control else None
    return body, rows, gaps, other


def report(target, rows, gaps, other):
    evidence = ownership.ownership(target)
    summary, calls = ownership.destinations(target)
    total = dict(windows=len(rows), bytes=sum(r["extent"] for r in rows),
                 fields=sum(len(r["fields"]) for r in rows),
                 raw_equal=sum(r["raw_equal_bytes"] for r in rows),
                 fixed_equal=sum(r["fixed_equal_bytes"] for r in rows))
    doc = dict(target=elf.SHA256, registration=hex(ROW), compared=total,
               functions=rows, mismatched_children=gaps, default_negative=other,
               instructions=evidence, code_references=summary)
    return doc, calls


def dump(data):
    return (json.dumps(data, indent=1) + "\n").encode()


def call_list(calls):
    lines = ["destination\towner\tinstruction\tkind"]
    for dest, uses in calls.items():
        for use in uses:
            lines.append("\t".join([dest, *use]))
    return ("\n".join(lines) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--twice", action="store_true")
    args = parser.parse_args()
    os.chdir(ROOT)
    image = elf.load_target()
    print("RE-008 #3926 Linux x86-64 node #115", elf.SHA256)
    placed, rows, gaps, other = rebuild(image)
    if args.twice:
        require((placed, rows, gaps, other) == rebuild(image), "two builds differ")
        print("two independent probe links agree")
    doc, calls = report(image, rows, gaps, other)
    for name, content in [("placed.bin", placed), ("records.json", dump(doc)),
                          ("code-references.tsv", call_list(calls))]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, f"{name} differs")
        print(digest(content), name)
    for r in rows:
        print(r["start"], r["extent"], "raw", r["raw_equal_bytes"], "fixed", r["fixed_equal_bytes"],
              "fields", len(r["fields"]), "unwind", r["unwind"])
    print("joint matches", doc["compared"])
    for r in gaps:
        print("outside match set", r["start"], r["extent"], "fixed differences", len(r["fixed_misses"]),
              "unwind", r["unwind"])
    print("default import limit, 304-byte row, fixed differences", len(other["fixed_misses"]))
    print("single hop", doc["code_references"])


if __name__ == "__main__":
    main()
