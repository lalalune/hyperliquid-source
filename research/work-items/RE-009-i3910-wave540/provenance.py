"""Check source, compiler and historical record identities at the frozen baseline."""
from pathlib import Path
from subprocess import check_output
import json

from inputs import HERE, ROOT, ROOTS, sha, check, encode

BASE = "49bd592fdcd0d9d4d4c80d981ad292c909b182c2"
DECODE = "research/work-items/RE-009-i3910-decode-full/"


def git_blob(name):
    return check_output(["git", "show", BASE+":"+name], cwd=ROOT)


def sources():
    files = set()
    for job in json.loads((HERE/"previous.json").read_bytes()):
        row = job["row"]
        while row:
            files.update([row["source"]["path"], row["relocations"]["path"]])
            row = row.get("prior_candidate")
    files.update(json.loads((HERE/"prediction.json").read_bytes())["files"])
    files.update(DECODE+name for name in ("build.sh", "stage.py", "layout.rs", "PINNED.sha256", "offline.log"))
    files.update("research/work-items/RE-009-i3910-storage-integration/"+name
                 for name in ["edges.tsv", "slots.tsv"])
    files.update(str(Path(p).parent/"MANIFEST.sha256") for p in sorted(files)
                 if "storage-integration/" not in p)
    return sorted(files)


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
    historical_src, prior_difference = {}, {}
    for line in git_blob(DECODE+"PINNED.sha256").decode().splitlines():
        expected, path = line.split(None, 1)
        actual = sha(git_blob(path))
        if path == "research/work-items/RE-009-i3910-storage-reference-check/verify.py":
            check(expected != actual, "prior checker mismatch retained")
            prior_difference[path] = dict(old_pin=expected, at_base=actual)
        else:
            check(expected == actual, "pinned decode-full source "+path)
            historical_src[path] = actual
    return dict(base=BASE, registry=shards, packet_inputs=inputs, decode_source=historical_src, prior_checker_difference=prior_difference,
                previous=sha((HERE/"previous.json").read_bytes()))


def verify(historical_run=False):
    doc = json.loads((HERE/"provenance.json").read_bytes())
    check(doc["base"] == BASE and doc["previous"] == sha((HERE/"previous.json").read_bytes()),
          "prior rows pin")
    check(set(doc["packet_inputs"]) == set(sources()), "all prior packet inputs")
    for path, h in doc["packet_inputs"].items():
        check(sha((ROOT/path).read_bytes()) == h, "prior packet hash "+path)
    if historical_run:
        check(doc == historical(), "baseline git replay")
    print("PASS", BASE, len(doc["registry"]), "registry shards", len(doc["packet_inputs"]),
          "pinned packet files", len(doc["decode_source"]), "historical compiler inputs",
          "git_checked", historical_run)


if __name__ == "__main__":
    report = historical()
    print(encode(report).decode(), end="")
