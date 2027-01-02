"""RE-001 #3929. Reconcile seven #115 inventories and the pool replacement."""
import csv
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import subprocess

from replay_replace import PREV, HERE, ROOT, REPLACE, ID, base, closure, insertion, pool, sha

REV = "3cacac2966956ef550cb286e82f4965cff4adae5"


def reconcile(t, g):
    raw = subprocess.check_output(["git", "show", REV + ":research/catalogue/byte-coverage.json"])
    catalog = json.loads(raw)
    if not (catalog["targets"]["node115"]["sha256"] == base.SHA):
        raise AssertionError()
    header, *old = csv.reader((PREV / "members.tsv").read_text().splitlines(), delimiter="\t")
    previous = {int(r[0], 16): r for r in old}
    if not (len(previous) == len(old) == 3634):
        raise AssertionError()
    choices = json.loads((pool.OWNERS / "records.json").read_bytes())
    if not (choices["target_sha256"] == base.SHA):
        raise AssertionError()
    excluded = {int(a, 16) for group in choices["groups"] for a in group["proposed_dependency"]}
    if not (len(excluded) == 4 and excluded.isdisjoint(previous)):
        raise AssertionError()
    known, assigned, placed = {}, {}, []
    for w in catalog["windows"] + catalog["extent_mismatches"]:
        if w["target"] != "node115":
            continue
        a = w["start"]
        owner = "dep/" + w["dependency"] if w.get("dependency") else w["component"]
        if g.end.get(a) != w["end"]:
            if not (a not in previous and owner not in closure.LANE):
                raise AssertionError()
            continue
        if not (a not in known):
            raise AssertionError()
        known[a] = owner
        if owner not in closure.LANE or a in excluded:
            continue
        if not (sha(t.read(a, w["end"] - a)) == w["target_body_sha256"]):
            raise AssertionError()
        status = "raw" if w.get("raw_equal") else "reloc" if w.get("relocation_qualified") else "miss"
        assigned[a] = [owner, status, w["id"]]
        if "placement" in w["source_kind"].lower():
            placed.append(hex(a))
    for a, r in previous.items():
        if a not in known:
            if not (r[3] in ("miss", "open")):
                raise AssertionError()
            assigned[a] = r[2:5]
    if not (REPLACE not in known and 0x43bc750 not in known):
        raise AssertionError()
    if not ({a for a, r in previous.items() if r[3] == "context"} == {0x449fd20, 0x549e040}):
        raise AssertionError()
    for a in (0x449fd20, 0x549e040):
        if not (assigned[a][:2] == ["dex-registry", "raw"] and hex(a) in placed):
            raise AssertionError()
        if not (t.read(pool.resolve(t, a+3), 12) == b"Hip3Deployer"):
            raise AssertionError()
    locations, _, anchors = closure.anchors(g)
    identical = defaultdict(list)
    for a in g.starts:
        identical[sha(t.read(a, g.end[a] - a))].append(a)
    peers = {a: hex(group[0]) for group in identical.values() if len(group) > 1 for a in group}
    stops = {a for a, owner in known.items() if not owner.startswith("dep/")}
    rows, stats, paths = [], {}, []
    for c in closure.LANE:
        own = {a for a, row in assigned.items() if row[0] == c}
        ordinary = closure.walk(g, own, known)
        expanded = closure.walk(g, own, stops)
        def unassigned(reached):
            return {a for kind, a in reached if kind == "f" and a not in known and a not in assigned}
        near, far = unassigned(ordinary), unassigned(expanded)
        if not (near <= far):
            raise AssertionError()
        for a in sorted(far):
            parents = ordinary if a in near else expanded
            trail = [("f", a)]
            while (prev := parents[trail[-1]]) is not None:
                if not (trail[-1] in g.edges[prev]):
                    raise AssertionError()
                trail.append(prev)
            if not (trail[-1][1] in own):
                raise AssertionError()
            deps = [known[x] for kind, x in reversed(trail[:-1])
                    if kind == "f" and x in known]
            if not (all(d.startswith("dep/") for d in deps) and bool(deps) == (a not in near)):
                raise AssertionError()
            paths.append([c, hex(a), hex(g.end[a]), peers.get(a, "-"),
                          closure.join(locations[a]), closure.join(anchors[a]),
                          ",".join(deps) or "-", ">".join(f"{k}{x:x}" for k, x in reversed(trail))])
        stats[c] = dict(count=len(own), near=len(near), through_dependencies=len(far),
                        indirect_sites=sum(len(g.indirect[a]) for a in own))
        for a in sorted(own):
            refs = g.referrers(a)
            rows.append([hex(a), hex(g.end[a]), *assigned[a], peers.get(a, "-"),
                         closure.join(locations[a]), closure.join(anchors[a]), str(len(refs)),
                         closure.join(hex(x) for x in sorted(refs)[:3])])
    if not (len(rows) == len(assigned)):
        raise AssertionError()
    closure.HERE = HERE
    closure.emit("paths.tsv", "component start end raw_group locations anchors dependencies path",
                 paths, "--write" in sys.argv)
    summary = dict(commit=REV, sha256=sha(raw), components=stats, placement_label=sorted(placed),
                   removed={hex(a): known[a] for a in sorted(previous.keys() - assigned.keys())})
    return summary, header, rows


def inventory(t, g):
    # Freeze traversal at the catalogue before this packet. The compiled
    # replacement changes comparison status, never the set of roots.
    work = ROOT / "work/evm-pool-replace"
    summary, header, rows = reconcile(t, g)
    by_address = {int(r[0], 16): r for r in rows}
    if not (len(rows) == len(by_address) and 0x43bc750 not in by_address):
        raise AssertionError()
    row = by_address[REPLACE]
    if not (row[1:4] == ["0x4210dfe", "evm", "miss"]):
        raise AssertionError()
    record = json.loads((HERE / "records.json").read_bytes())
    if not (record["target_sha256"] == base.SHA):
        raise AssertionError()
    if not (record["target_body_sha256"] == sha(t.read(REPLACE, 286))):
        raise AssertionError()
    result = base.byte_progress.compare((HERE / "body.bin").read_bytes(),
                                        t.read(REPLACE, 286), record["relocations"])
    if not (result == record["comparison"] and result["relocation_qualified"]):
        raise AssertionError()
    row[3:5] = ["reloc", ID]
    if not (row == record["inventory"]["updated"]):
        raise AssertionError()
    prior = (PREV / "members.tsv").read_bytes()
    if not (sha(prior) == record["inventory"]["prior_sha256"]):
        raise AssertionError()
    old = {int(r[0], 16): r for r in list(csv.reader(prior.decode().splitlines(), delimiter="\t"))[1:]}
    changes = []
    for a in sorted(old.keys() | by_address.keys()):
        before, after = old.get(a), by_address.get(a)
        if before and after:
            if not (before[:3] == after[:3] and before[5:] == after[5:]):
                raise AssertionError()
            if before[3:5] == after[3:5]:
                continue
        changes.append([hex(a), hex(g.end[a]), *(before[2:5] if before else ["-"]*3),
                        *(after[2:5] if after else [summary["removed"][hex(a)], "-", "-"])])
    for c, s in summary["components"].items():
        own = [r for r in rows if r[2] == c]
        if not (len(own) == s["count"]):
            raise AssertionError()
        s["split"] = Counter(r[3] for r in own)
        s["bytes"] = sum(int(r[1], 16) - int(r[0], 16) for r in own)
        s["with_raw_peer"] = sum(r[5] != "-" for r in own)
    closure.HERE = HERE
    write = "--write" in sys.argv
    closure.emit("members.tsv", " ".join(header), rows, write)
    closure.emit("changes.tsv", "start end former class evidence current comparison id", changes, write)
    insertion.HERE, insertion.REV, insertion.WORK = HERE, REV, work
    summary["edges"] = insertion.xrefs(g, rows)
    summary["frontier"] = insertion.frontier(g, rows, summary)
    summary["total"] = Counter(r[3] for r in rows)
    summary["target_sha256"] = base.SHA
    summary["from_prune_sha256"] = sha(prior)
    summary["members_sha256"] = sha((HERE / "members.tsv").read_bytes())
    closure.save("inventory.json", json.dumps(summary, indent=1, sort_keys=True) + "\n", write)
    print(len(rows), summary["total"])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    target = base.Target()
    inventory(target, closure.Graph(target.raw, "--cache" in sys.argv))
