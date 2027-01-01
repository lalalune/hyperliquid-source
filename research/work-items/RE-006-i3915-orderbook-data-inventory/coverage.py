"""RE-006 #3915: which data addresses of data.tsv a registered node #115 data window covers.

Default mode checks that coverage.tsv lists exactly the addresses and kinds of data.tsv; the
window column is a snapshot of research/data-windows.json and every shard it lists (plus research/data-windows/*.json), and changes since then are counted
on stderr only. --write regenerates coverage.tsv from the current registry. Only the data window
that contains the first byte of an address counts; an item's size is not known for .rodata.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COLUMNS = ["address", "section", "kind", "window", "component"]


def registry():
    spans = []
    index = json.loads((ROOT / "research/data-windows.json").read_text())
    paths = {ROOT / "research/data-windows.json"} | {ROOT / s for s in index.get("shards", [])}
    paths |= set((ROOT / "research/data-windows").glob("*.json"))
    for path in sorted(paths):
        if not path.exists():
            continue
        doc = json.loads(path.read_text())
        for key in ("windows", "data_windows"):
            for w in doc.get(key, []) if isinstance(doc, dict) else []:
                if w.get("target") == "node115" and "address" in w:
                    spans.append((int(w["address"]), int(w["address"]) + int(w["size"]), w["id"],
                                  ("library:" if w.get("dependency") else "") + w["component"]))
    spans.sort()
    starts = [s[0] for s in spans]

    def find(va):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and va < spans[i][1]:
            return spans[i][2], spans[i][3]
        return "open", "-"
    return find


def rows():
    with (HERE / "data.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t", strict=True):
            yield row["address"], row["section"], row["kind"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    find = registry()
    live = [[a, s, k, *find(int(a, 16))] for a, s, k in rows()]
    path = HERE / "coverage.tsv"
    if args.write:
        path.write_text("\n".join("\t".join(r) for r in [COLUMNS, *live]) + "\n")
    table = list(csv.reader(io.StringIO(path.read_text()), delimiter="\t", strict=True))[1:]
    if [r[:3] for r in table] != [r[:3] for r in live]:
        raise ValueError("coverage.tsv does not list the addresses of data.tsv")
    total, covered, owner = collections.Counter(), collections.Counter(), collections.Counter()
    for a, s, k, w, c in table:
        total[s + " " + k] += 1
        if w != "open":
            covered[s + " " + k] += 1
            owner[c] += 1
    print("addresses", len(table))
    for key in sorted(total):
        print(f"snapshot: {key:32}{covered[key]:6} of {total[key]:5} covered by a data window")
    print("snapshot: covering window component", dict(sorted(owner.items())))
    print("coverage.tsv", hashlib.sha256(path.read_bytes()).hexdigest())
    moved = sum(r[3] != l[3] for r, l in zip(table, live))
    print(f"registry moved since the snapshot: {moved} addresses changed window", file=sys.stderr)


if __name__ == "__main__":
    main()
