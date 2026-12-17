"""RE-009 #3923. Evidence for the owner of each uncompared function near the abci component, read from node #115."""
from collections import Counter
from pathlib import Path
import argparse
import bisect
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-fde-component-ownership"))
import ownership

ROOT = HERE.parents[2]
COLUMNS = ("start", "end", "bytes", "listed_by", "class", "owner", "private_files", "library_files",
           "callers", "pointer_slots", "tail_jump_callers")


def library(path):
    """Short crate name of a non-private Location path."""
    m = re.search(r"/rustc/[0-9a-f]+/library/(\w+)", path)
    if m:
        return m[1]
    m = re.search(r"/registry/src/[^/]+/([^/]+)/", path) or re.search(r"/git/checkouts/([^/]+)/", path)
    return m[1] if m else path.split("/src/")[0].rsplit("/", 1)[-1]


def build(listed, workers):
    """listed: {start: "inventory", "allocation" or "both"}."""
    image, fdes, rows = ownership.graph(workers)
    components = json.loads((ROOT / "research/components.json").read_bytes())
    components = components.get("components", components) if isinstance(components, dict) else components
    extent, starts = dict(fdes), [s for s, _ in fdes]
    locations = image.locations()
    refs = {start: data for start, _, _, data, _ in rows}

    def holder(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    callers, slots = {s: set() for s in listed}, Counter()
    for start, branches, taken, _, _ in rows:
        for target in branches | taken:
            h = holder(target)
            if h in callers and h != start:
                callers[h].add(start)
    for place, target in image.relative.items():
        if target in callers and not image.within(place, ".got"):
            slots[target] += 1
    table = []
    for start in sorted(listed):
        files = {locations[r] for r in refs[start] if r in locations}
        private = {f: ownership.component(f, components) for f in files}
        owned = {c for c in private.values() if c}
        outside = sorted({library(f) for f, c in private.items() if not c})
        if len(owned) == 1:
            kind, owner = "one-component", owned.pop()
        elif owned:
            kind, owner = "several-components", "open: " + ",".join(sorted(owned))
        elif files:
            kind, owner = "library-only", "open"
        else:
            kind, owner = "no-location", "open"
        table.append([hex(start), hex(extent[start]), extent[start]-start, listed[start], kind, owner,
                      ",".join(sorted(f for f, c in private.items() if c)), ",".join(outside),
                      len(callers[start]), slots[start],
                      sum(extent[c]-c < 6 for c in callers[start])])
    return table


def write(table, path):
    path.write_text("\n".join("\t".join(map(str, r)) for r in [COLUMNS, *table]) + "\n")


def read(path):
    rows = [line.split("\t") for line in path.read_text().splitlines()]
    assert tuple(rows[0]) == COLUMNS
    return rows[1:]


def summary(table):
    out = {}
    for r in table:
        key = r[4] + (" " + r[5] if r[4] in ("one-component",) else "")
        n, b = out.get(key, (0, 0))
        out[key] = (n + 1, b + int(r[2]))
    return dict(sorted(out.items(), key=lambda x: -x[1][1]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = HERE / "evidence.tsv"
    old = read(path)
    table = build({int(r[0], 16): r[3] for r in old}, args.workers)
    if args.write:
        write(table, path)
    assert [list(map(str, r)) for r in table] == read(path), "table drift"
    print(ownership.TARGET.name, "functions", len(table), "bytes", sum(r[2] for r in table))
    for key, (n, b) in summary(table).items():
        print("  %-34s %4d functions %7d bytes" % (key, n, b))


if __name__ in ("__main__",):
    main()
