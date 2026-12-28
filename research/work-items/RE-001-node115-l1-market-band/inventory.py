"""Regenerate seven inventories and their complete edge lists under work/."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import subprocess
import sys

from band_check import HERE, WORK, base, closure, pool, sha, BAND, ID

REV = "5b75fa47b95c32c2886c75532a326a384631fcd3"


def previous():
    source = HERE.parent/"RE-001-node115-evm-pool-replace"/"members.tsv"
    delta = HERE.parent/"RE-001-node115-evm-pool-submit"/"delta.json"
    d = json.loads(delta.read_bytes())
    assert d["target_sha256"] == base.SHA and sha(source.read_bytes()) == d["members_before"]
    header,*old = csv.reader(source.read_text(encoding="utf-8").splitlines(),delimiter="\t")
    prior = {int(r[0],16):r for r in old+d["upsert"] if r[0] not in d["transfers"]}
    assert len(prior) == 3640 and header == d["columns"]
    return header, prior, sha(delta.read_bytes())


def main():
    t = base.Target()
    closure.WORK.mkdir(exist_ok=True)
    g = closure.Graph(t.raw,"--cache" in sys.argv)
    header, before, delta = previous()
    raw = subprocess.check_output(["git","show",REV+":research/catalogue/byte-coverage.json"])
    catalog = json.loads(raw)
    assert catalog["targets"]["node115"]["sha256"] == base.SHA
    owners = json.loads((pool.OWNERS/"records.json").read_bytes())
    assert owners["target_sha256"] == base.SHA
    excluded = {int(a,16) for group in owners["groups"] for a in group["proposed_dependency"]}
    assert len(excluded) == 4 and excluded.isdisjoint(before)
    known, assigned = {}, {}
    for w in catalog["windows"] + catalog["extent_mismatches"]:
        if w["target"] != "node115":
            continue
        a = w["start"]
        owner = "dep/"+w["dependency"] if w.get("dependency") else w["component"]
        if g.end.get(a) != w["end"]:
            assert a not in before and owner not in closure.LANE
            continue
        assert a not in known
        known[a] = owner
        if owner not in closure.LANE or a in excluded:
            continue
        assert sha(t.read(a,w["end"]-a)) == w["target_body_sha256"]
        status = "raw" if w.get("raw_equal") else "reloc" if w.get("relocation_qualified") else "miss"
        assigned[a] = [owner,status,w["id"]]
    for a,r in before.items():
        if a not in known:
            assert r[3] in ("miss","open")
            assigned[a] = r[2:5]
    assert assigned[BAND][:2] == ["l1-shared","open"]
    assert (HERE/"placed.bin").read_bytes() == t.read(BAND,g.end[BAND]-BAND)
    assigned[BAND] = ["l1-shared","raw",ID]
    assert len(assigned) == 3642 and before.keys() <= assigned.keys()
    locations,_,anchors = closure.anchors(g)
    groups = defaultdict(list)
    for a in g.starts:
        groups[sha(t.read(a,g.end[a]-a))].append(a)
    twins = {a:hex(v[0]) for v in groups.values() if len(v)>1 for a in v}
    stops = {a for a,k in known.items() if not k.startswith("dep/")}
    rows, paths, members, stats = [], [], {}, {}
    frontier = set()
    for c in closure.LANE:
        own = members[c] = {a for a,r in assigned.items() if r[0]==c}
        direct = closure.walk(g,own,known)
        extended = closure.walk(g,own,stops)
        def pending(seen):
            return {a for k,a in seen if k=="f" and a not in known and a not in assigned}
        near, far = pending(direct), pending(extended)
        assert near <= far
        frontier.update(far)
        for a in sorted(far):
            tree = direct if a in near else extended
            path = [("f",a)]
            while (par := tree[path[-1]]) is not None:
                assert path[-1] in g.edges[par]
                path.append(par)
            assert path[-1][1] in own
            paths.append([c,hex(a),hex(g.end[a]),"direct" if a in near else "dependency",
                          ">".join(f"{k}{x:x}" for k,x in reversed(path))])
        for a in sorted(own):
            refs = g.referrers(a)
            rows.append([hex(a),hex(g.end[a]),*assigned[a],twins.get(a,"-"),closure.join(locations[a]),
                         closure.join(anchors[a]),str(len(refs)),closure.join(hex(x) for x in sorted(refs)[:3])])
        stats[c] = dict(total=len(own),split=Counter(assigned[a][1] for a in own),
                        peers=len(own & twins.keys()),near=len(near),expanded=len(far),
                        indirect=sum(len(g.indirect[a]) for a in own))
    assert len(rows) == len(assigned)
    changes = [r for r in rows if before.get(int(r[0],16)) != r]
    assert {r[0] for r in changes} == {"0x38d3490","0x5360b00","0x5b640d0",hex(BAND)}
    closure.HERE = WORK
    closure.emit("members.tsv"," ".join(header),rows,True)
    closure.emit("paths.tsv","component start end route path",paths,True)
    edges = closure.xrefs(g,members,True)
    hashes = {f:sha((WORK/f).read_bytes()) for f in ["members.tsv","paths.tsv","xrefs.tsv"]}
    result = dict(target_sha256=base.SHA,revision=REV,catalogue_sha256=sha(raw),prior_delta=delta,
                  columns=header,upsert=changes,components=stats,edges=edges,unassigned=len(frontier),
                  total=Counter(r[3] for r in rows),reconstructed=hashes)
    closure.HERE = HERE
    closure.save("inventory.json",json.dumps(result,sort_keys=True,indent=1)+"\n","--write" in sys.argv)
    print(len(rows),result["total"],"unassigned",len(frontier))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
