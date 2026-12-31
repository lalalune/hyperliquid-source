#!/usr/bin/env python3
"""Unwind and exception records of the counted bridge functions that no earlier comparison covers.

  rest.py                  recompute the #115 side of every record and the list of open functions; no build
  rest.py OBJDIR --write   compare the objects that keep.py kept under OBJDIR/<packet>, and
                           write records.json (records of other functions stay) and open.tsv

keep.py is in RE-011-i3917-bridge-unwind-objects: `keep.py WORK OBJDIR/<packet> <packet>/verify.py` runs a packet's own build and keeps its objects.
The comparison (CIE, CFA instructions, call sites with landing pads and actions) is ue.py of the same packet.
"""
import csv
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
FIRST = ITEMS / "RE-011-i3917-bridge-unwind-objects"
spec = importlib.util.spec_from_file_location("ue", FIRST / "ue.py")
ue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ue)


def counted():
    with (ITEMS / "RE-011-i3917-bridge-function-inventory/inventory.tsv").open() as rows:
        return {int(r["start_va"], 16): int(r["size"]) for r in csv.DictReader(rows, delimiter="\t") if r["set"] == "A"}


def main():
    functions, bulk = counted(), ue.bulk()
    first = {int(r["start"], 16) for r in json.loads((FIRST / "records.json").read_text())["records"] if all(r["equal"].values())}
    rest = {a: n for a, n in functions.items() if bulk.get(a) != "equal" and a not in first}
    path = HERE / "records.json"
    if "--write" in sys.argv:
        objdir, registered = Path(sys.argv[1]), ue.windows()
        ue.windows = lambda: {n: [w for w in ws if w["start"] in rest] for n, ws in registered.items()}
        rows = ue.compare(objdir, [dict(objdir=p.name) for p in sorted(objdir.iterdir()) if p.is_dir()])
        new = {r["start"] for r in rows}
        rows += [r for r in json.loads(path.read_text())["records"] if r["start"] not in new] if path.exists() else []
        rows.sort(key=lambda r: int(r["start"], 16))
        path.write_text(json.dumps(dict(schema_version=1, issue=3917, target_sha256=ue.SHA, records=rows), indent=1, sort_keys=True) + "\n")
    records, node = json.loads(path.read_text())["records"], ue.Node()
    done = set()
    for r in records:
        start = int(r["start"], 16)
        if start not in rest or rest[start] != r["size"] or node.record(start, r["size"]) != r["node"]:
            raise SystemExit(f"{r['start']}: another #115 record")
        if all(r["equal"].values()) != (not r["object"]):
            raise SystemExit(f"{r['start']}: flags and fields disagree")
        if all(r["equal"].values()):
            done.add(start)
        print(r["start"], r["size"], r["objdir"], r["equal"], len((r["node"]["lsda"] or {"call_sites": []})["call_sites"]), "call sites")
    owner = {w["start"]: w["evidence"].split("/")[2] for ws in ue.windows().values() for w in ws if w["start"] in rest}
    text = "function\tsize\tcall sites\tpacket of the window\n" + "".join(
        f"{a:#x}\t{rest[a]}\t{len((node.record(a, rest[a])['lsda'] or {'call_sites': []})['call_sites'])}\t{owner.get(a, 'another component')}\n"
        for a in sorted(set(rest) - done))
    if "--write" in sys.argv:
        (HERE / "open.tsv").write_text(text)
    if (HERE / "open.tsv").read_text() != text:
        raise SystemExit("open.tsv is another list")
    print(f"{len(functions)} counted functions: {len(functions) - len(rest)} equal in earlier comparisons, {len(done)} here, "
          f"{len(rest) - len(done)} open ({sum(n for a, n in rest.items() if a not in done)} bytes)")


if __name__ == "__main__":
    main()
