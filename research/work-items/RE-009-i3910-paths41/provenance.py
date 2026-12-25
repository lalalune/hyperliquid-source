"""Check the exact historical registry, compiler inputs and disjoint witnesses."""
from pathlib import Path
from subprocess import check_output
import json
import re

from inputs import HERE, ROOT, ROOTS, sha, check, encode, reference

BASE = "a75b51a99d25661bbe74bc854e1bbaf11841283f"
STUB = "research/work-items/RE-009-i3910-paths41/"


def git_blob(name):
    return check_output(["git", "show", BASE+":"+name], cwd=ROOT)


def sources():
    files = set()
    for job in json.loads((HERE/"previous.json").read_bytes()):
        row = job["row"]
        while row:
            if "path" in row:
                files.add(row["path"])
                row = reference(row)
            for key in ("source", "relocations"):
                if isinstance(row[key], dict):
                    files.add(row[key]["path"])
            row = row.get("prior_candidate")
    files.update(json.loads((HERE/"prediction.json").read_bytes())["files"])
    files.update(str(Path(p).parent/"MANIFEST.sha256") for p in sorted(files))
    files.update("research/work-items/RE-009-i3910-storage-integration/"+name
                 for name in ["edges.tsv", "slots.tsv"])
    return sorted(files)


def compiler():
    own, historical, units = {}, {}, {}
    for name in ["build", "more", "shared", "ownership", "shell", "borrow"]:
        log = (HERE/(name+".log")).read_text()
        for h, p in re.findall(r"^([a-f0-9]{64})  ([^\n]+)$", log, flags=re.M):
            if p.startswith("/"):
                continue
            if p.endswith(".o"):
                units[p] = h
            elif p.startswith(STUB):
                check(sha((HERE/Path(p).name).read_bytes()) == h, "probe source "+p)
                own[p] = h
            else:
                historical[p] = h
    listed = {}
    for p in ["objects.json", "owners.json"]:
        listed.update(json.loads((HERE/p).read_bytes())["objects"])
    check(listed == units and len(units) == 134, "complete recorded ET_REL inventory")
    check(len(historical) == 7 and len(own) == 13, "source set")
    return own, historical


def historical():
    jobs = json.loads((HERE/"previous.json").read_bytes())
    check([j["row"]["start"] for j in jobs] == list(ROOTS), "exact prior scope")
    shards = {}
    for shard in sorted({job["shard"] for job in jobs}):
        data = git_blob(shard)
        rows = {r["id"]: r for r in json.loads(data)["windows"]}
        for job in jobs:
            if job["shard"] == shard:
                check(rows[job["row"]["id"]] == job["row"], "unmodified baseline row")
        shards[shard] = sha(data)
    inputs = {}
    for p in sources():
        data = git_blob(p)
        check(sha(data) == sha((ROOT/p).read_bytes()), "changed input "+p)
        inputs[p] = sha(data)
    own, prior = compiler()
    for p, h in prior.items():
        check(h == sha(git_blob(p)), "compiler source at baseline "+p)
    return dict(base=BASE, registry=shards, packet_inputs=inputs, compiler_source=prior, probes=own,
                previous=sha((HERE/"previous.json").read_bytes()))


def verify(historical_run=False):
    doc = json.loads((HERE/"provenance.json").read_bytes())
    check(doc["base"] == BASE and doc["previous"] == sha((HERE/"previous.json").read_bytes()),
          "prior rows pin")
    check(set(doc["packet_inputs"]) == set(sources()), "all prior packet inputs")
    for path, h in doc["packet_inputs"].items():
        check(sha((ROOT/path).read_bytes()) == h, "prior packet hash "+path)
    check(compiler() == (doc["probes"], doc["compiler_source"]), "compiler log pins")
    if historical_run:
        check(doc == historical(), "baseline git replay")
    print("PASS", BASE, len(doc["registry"]), "registry shards", len(doc["packet_inputs"]),
          "pinned packet files", len(doc["compiler_source"]), "historical compiler inputs",
          len(doc["probes"]), "probe inputs", "git_checked", historical_run)


if __name__ == "__main__":
    print(encode(historical()).decode(), end="")
