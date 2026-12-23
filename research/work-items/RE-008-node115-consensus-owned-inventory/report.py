"""Print the per-row evidence behind the owner-table, inlined-into-other, callers-elsewhere and emulated-entry
pool-literal classes (live registry for caller owners; output changes as windows land). See README.md."""
import csv
import gzip
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import inventory  # noqa: E402
from graph import Graph  # noqa: E402

g = Graph((ROOT / "artifacts/node/115/hl-node").read_bytes())
rows = {}
for name in ("inventory.tsv", "candidates.tsv"):
    with (HERE / name).open() as handle:
        rows.update({int(r["start"], 16): r for r in csv.DictReader(handle, delimiter="\t")})
comp = {}
for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]:
    if w["target"] == "node115":
        comp[w["start"]] = "dep" if w.get("dependency") else w["component"]
with gzip.open(ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz", "rt") as handle:
    owners = {int(r["start_va"], 16): r for r in csv.DictReader(handle, delimiter="\t")}


def of(cls):
    return [s for s in sorted(rows) if rows[s]["class"] == cls]


print("section: owner-table rows (class, owner and rule from RE-001 owners.tsv.gz)")
for s in of("owner-table"):
    r = owners[s]
    print(hex(s), rows[s]["size"], r["class"], r["owner"], r["rule"])
print("section: distinct first-party panic Locations and callers of inlined-into-other rows (inventory.locations)")
for s in of("inlined-into-other"):
    own, other = inventory.locations(g, s)
    print(hex(s), "consensus", own, "other", other, "files", rows[s]["sources"],
          "callers", ",".join(hex(c) for c in sorted(g.callers_of.get(s, ()))))
print("section: callers-elsewhere rows and the live registered owner of each caller (dependency windows as dep)")
for s in of("callers-elsewhere"):
    print(hex(s), rows[s]["size"], "callers",
          ",".join(f"{c:#x}={comp.get(c, 'unregistered')}" for c in sorted(g.callers_of.get(s, ()))))
print("section: emulated-entry rows (emulated.tsv, checked against the packet's verify.py constants and the FDE)")
entries = inventory.emulated(g)
for s in of("emulated-entry"):
    print(hex(s), rows[s]["end"], rows[s]["size"], entries[s], "callers",
          ",".join(f"{c:#x}={rows.get(c, {}).get('class', '-')}" for c in sorted(g.callers_of.get(s, ()))))
print("section: pool-literal rows: the exclusive .rodata literal, its nearest literals on both sides and their users")
pool = inventory.pool_literals(g, {s: r["class"] for s, r in rows.items()} | {s: "caller-only" for s in of("pool-literal")})
users = dict()
for src, targets in g.ro_users.items():
    for t in targets:
        users.setdefault(t, set()).add(src)
for s in of("pool-literal"):
    t, lo, hi = pool[s]
    text = g.read(t, 32).split(b"\0")[0][:24]
    print(hex(s), rows[s]["size"], "literal", hex(t), repr(text), "callers",
          ",".join(f"{c:#x}={rows.get(c, dict()).get('class', '-')}" for c in sorted(g.callers_of.get(s, ()))))
    for side, n in (("before", lo), ("after", hi)):
        print("  ", side, hex(n), repr(g.read(n, 24)), ",".join(f"{u:#x}={rows[u]['class']}" for u in sorted(users[n])))
