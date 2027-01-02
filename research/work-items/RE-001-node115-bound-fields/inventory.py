"""Regenerate the eight-component list and resolve all singleton dispatch slots."""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import json
import sys
import runpy
from types import SimpleNamespace
census = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("census.py"))))

HERE = census.HERE
LEAF = Path("research/work-items/RE-001-node115-leaf-receivers")
BASE = "0e349ffbaf9ba337748455eec6ee14020a84b1ad"
HASH = "d9cebbb606a65a2dc7cd711f8e18c51e7154f36eb9051f88247f50bd7ee254cb"
old, index, out = map(Path, sys.argv[1:])
out.mkdir(exist_ok=True, parents=True)
# Preserve all earlier non-registry holds and the packed-time comparison.
sys.argv = [str(LEAF / "review.py"), str(old), str(out / "prior")]
ctx = runpy.run_path(sys.argv[0])
if not ((out / "prior/members.tsv").read_bytes() == (LEAF / "members.tsv").read_bytes()):
    raise AssertionError()
check = ctx["check"]
c = ctx["c"]
reg = ctx["load_registry"](index)
if not (c.sha(json.dumps(reg, sort_keys=True, separators=(",", ":")).encode()) == HASH):
    raise AssertionError()
prior = ctx["members"]
ends = ctx["ends"]
windows = {r["start"]: r for r in reg["windows"] if r["target"] == "node115"}
pins = reg["evidence_sha256"].copy()
data = (HERE / "census.json").read_bytes()
doc = json.loads(data)
if not (doc["target_sha256"] == c.SHA):
    raise AssertionError()
delta = census.historical_delta(doc["records"], c.sha((HERE / "bodies.bin").read_bytes()), c.sha(data))
for add in (ctx["delta"], delta):
    for r in add["windows"]:
        if not (r["start"] not in windows):
            raise AssertionError()
        windows[r["start"]] = r
    pins.update(add["evidence_sha256"])
check.__globals__.update(BASE=BASE, pins=pins)
for name in ("fetch", "doc"):
    ctx[name].cache_clear()

roles = defaultdict(set)
routes = []
for root, rec in json.loads((HERE / "layout.json").read_text()).items():
    va = int(root, 16)
    roles[va].add("loop")
    for i, (offset, desc, size, alignment, drop, visit, ctor) in enumerate(rec["fields"]):
        for role, addr in zip(("drop", "visit", "fresh"), (drop, visit, ctor)):
            fn = int(addr, 16)
            if not fn:
                continue
            if not (ends[fn] > fn):
                raise AssertionError()
            roles[fn].add(role)
            routes.append((root, i, offset, desc, role, addr, hex(ends[fn])))
for r in doc["constructors"]:
    roles[int(r["start"], 16)].add("initialize")
for parent, *rest in doc["parents"]:
    roles[int(parent, 16)].add("caller")
print("bound fields", BASE, c.SHA)
members = {}
for va, oldrow in prior.items():
    if va not in windows:
        if not (oldrow[2] not in ("raw", "raw-flagged", "reloc") or va == 0x141b1e0):
            raise AssertionError()
        members[va] = oldrow
for va, r in windows.items():
    if r.get("dependency") or r["component"] not in ctx["components"]:
        continue
    status, size, raw, fixed = check(r)
    if va == 0x141b1ff or va in ctx["held"]:
        continue
    if not (ends[va] == r["end"]):
        raise AssertionError()
    if status == "raw" and ("prior_candidate" in r or "placed" in r["source"]["path"]):
        status = "raw-flagged"
    owner = r["component"]
    basis = prior[va][1] if va in prior else "registry"
    if basis.startswith("reader-from-"):
        owner = prior[va][0]
    if "loop" in roles.get(va, ()):
        basis = "singleton-loop"
        if not (owner == "abci" and status == "reloc"):
            raise AssertionError()
    members[va] = owner, basis, status, size, raw, fixed, r["id"]
# The two state-hash roots and the shared capture visitor are themselves
# ABCI receivers. Do not give their unbuilt parallel work paths byte credit.
for va in (0x2b7f5b0, 0x54423c0, 0x3d2a000):
    if not (va not in windows and va in roles and "caller" in roles[va]):
        raise AssertionError()
    members[va] = "abci", "root-caller", "open", "-", "-", "-", "parents+census"
if not (all(r["start"] in members for r in delta["windows"])):
    raise AssertionError()
print("added", len(members.keys()-prior.keys()), "removed", len(prior.keys()-members.keys()))
owners = {}
for va in roles:
    w = windows.get(va)
    if va in members:
        owners[va] = members[va][0]
    elif w:
        check(w)
        owners[va] = w.get("dependency", w["component"])
    else:
        owners[va] = "unassigned"
print("physical endpoints", len(roles), sorted(Counter(owners.values()).items()))
with (out / "dispatch.tsv").open("w") as file:
    writer = csv.writer(file, delimiter="\t", lineterminator="\n")
    writer.writerow("root index offset table role start end owner evidence".split())
    for r in routes:
        va = int(r[5], 16)
        writer.writerow([*r, owners[va], windows.get(va, {}).get("id", "-")])
inc, rel, edges = (ctx[k] for k in ("inc", "relative", "edges"))
with (out / "members.tsv").open("w") as file, (out / "edges.jsonl").open("w") as graph:
    writer = csv.writer(file, delimiter="\t", lineterminator="\n")
    writer.writerow("start end component basis status source_size raw fixed evidence family same_references roles".split())
    last = 0
    for va in sorted(members):
        if not (last <= va < ends[va] and (inc[va] or rel[va] or ctx["entries"][va])):
            raise AssertionError()
        last = ends[va]
        writer.writerow([hex(va), hex(last), *members[va], hex(ctx["family"][va]), hex(ctx["strict"][va]),
                         ",".join(sorted(roles.get(va, ()))) or "-"])
        calls = sorted((s, pc, k, slot) for s in inc[va] for pc, k, d, slot in edges[s] if d == va)
        record = dict(start=va, incoming=calls, outgoing=sorted(edges[va]), relative=sorted(rel[va]),
                      locations=sorted(ctx["loc"][va]), entries=sorted(ctx["entries"][va]),
                      literals=sorted(ctx["strings"][va]))
        print(json.dumps(record, sort_keys=True, separators=(",", ":")), file=graph)
for comp in sorted(ctx["components"])+["all"]:
    addrs = {a for a, v in members.items() if comp == "all" or v[0] == comp}
    external = {d for a in addrs for pc, k, d, slot in edges[a] if d not in members and d not in windows}
    print(comp, len(addrs), sum(ends[a]-a for a in addrs), len(external),
          sum(ctx["unresolved"][a] for a in addrs), sum(ctx["indirect"][a] for a in addrs),
          sorted(Counter(members[a][2] for a in addrs).items()))
for name in ("members.tsv", "edges.jsonl", "dispatch.tsv"):
    print(name, c.sha((out / name).read_bytes()))
