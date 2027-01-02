"""Rebuild the complete seven-component join and store its delta over replacement."""
import csv
import json
from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile

from replay_submit import HERE, PRIOR, START, ID, base, closure, sha
import inventory_check as prior

REV = "def335f8e2f3d0d17ca9337154fa2917b3a2c6b2"


def main():
    t = base.Target()
    graph = closure.Graph(t.raw, "--cache" in sys.argv)
    raw = (PRIOR/"members.tsv").read_bytes()
    if not (sha(raw) == json.loads((PRIOR/"inventory.json").read_bytes())["members_sha256"]):
        raise AssertionError()
    header,*old = csv.reader(raw.decode().splitlines(),delimiter="\t")
    before = {r[0]:r for r in old}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        prior.HERE,prior.REV = Path(tmp),REV
        args = sys.argv[:]
        try:
            sys.argv.append("--write")
            summary,columns,rows = prior.reconcile(t,graph)
        finally:
            sys.argv[:] = args
        if not (header == columns):
            raise AssertionError()
        after = {r[0]:r for r in rows}
        for a,p,source,key in [(prior.REPLACE,PRIOR,"body.bin",None),(START,HERE,"body.bin","submit")]:
            record = json.loads((p/"records.json").read_bytes())
            if not (record["target_sha256"] == base.SHA):
                raise AssertionError()
            if key:
                record = record[key]
            target = t.read(a,graph.end[a]-a)
            result = base.byte_progress.compare((p/source).read_bytes(),target,record["relocations"])
            if not (result["relocation_qualified"] and not result["raw_equal"]):
                raise AssertionError()
            r = after[hex(a)]
            if not (r[2:4] == ["evm","open" if key else "miss"]):
                raise AssertionError()
            r[3:5] = ["reloc",ID if key else prior.ID]
        if not (len(rows) == len(after) == 3640):
            raise AssertionError()
        if not (after[hex(START)] == json.loads((HERE/"records.json").read_bytes())["inventory"]["updated"]):
            raise AssertionError()
        changed = [r for r in rows if r != before.get(r[0])]
        removed = before.keys()-after.keys()
        if not (len(removed) == 20 and len(after.keys()-before.keys()) == 8 and len(changed) == 10):
            raise AssertionError()
        catalogue = subprocess.check_output(["git","show",REV+":research/catalogue/byte-coverage.json"])
        if not (sha(catalogue) == summary["sha256"]):
            raise AssertionError()
        catalog = json.loads(catalogue)
        transfers = {}
        for w in catalog["windows"] + catalog["extent_mismatches"]:
            a = w["start"]
            if w["target"] == "node115" and hex(a) in removed:
                if not (graph.end[a] == w["end"] and sha(t.read(a,w["end"]-a)) == w["target_body_sha256"]):
                    raise AssertionError()
                transfers[hex(a)] = "dep/"+w["dependency"] if w.get("dependency") else w["component"]
        if not (set(transfers) == removed):
            raise AssertionError()
        counts = {}
        members = {}
        for c in closure.LANE:
            group = [r for r in rows if r[2] == c]
            members[c] = {int(r[0],16) for r in group}
            counts[c] = dict(total=len(group),split=Counter(r[3] for r in group),
                             peers=sum(r[5]!="-" for r in group),indirect=summary["components"][c]["indirect_sites"])
        closure.HERE = Path(tmp)
        closure.emit("members.tsv"," ".join(columns),rows,True)
        edges = closure.xrefs(graph,members,True)
        digests = {name:sha((Path(tmp)/name).read_bytes()) for name in ["members.tsv","paths.tsv","xrefs.tsv"]}
        prev = PRIOR.parent/"RE-001-node115-seven-component-closure"/"xrefs.tsv"
        known = set(prev.read_text().splitlines()) | set((PRIOR/"extra-xrefs.tsv").read_text().splitlines())
        lines = (Path(tmp)/"xrefs.tsv").read_text().splitlines()
        extra = [r.split("\t") for r in lines if r not in known]
        if not (len(extra) == 8):
            raise AssertionError()
    result = dict(target_sha256=base.SHA,revision=REV,catalogue_sha256=summary["sha256"],
                  members_before=sha(raw),reconstructed=digests,columns=columns,upsert=changed,
                  transfers=transfers,edge_header=lines[0].split("\t"),extra_edges=extra,edges=edges,
                  components=counts,total=Counter(r[3] for r in rows))
    closure.HERE = HERE
    closure.save("delta.json",json.dumps(result,sort_keys=True,indent=1)+"\n","--write" in sys.argv)
    print(counts,result["total"])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
