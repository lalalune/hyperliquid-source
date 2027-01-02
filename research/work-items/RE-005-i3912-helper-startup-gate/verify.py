"""RE-005 #3912. Static replay for the two chain_ext startup callers on node #115."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cache_evidence as cache
import gate_pair as pair
import gate_states as states
import typed_gate
from gate_capture import (Capture, DIGEST, DRIVERS, EXECS, HERE, LAUNCH, POLLS, REPO, SOURCE,
                          VAULTS, need, sha)
from gate_objects import encode

PIN = "3ec973d625a1aced38545d4d46000651ed099323"
INVENTORIES = (
    "RE-010-node115-action-wire-mapped-inventory",
    "RE-010-node115-action-wire-function-inventory",
    "RE-010-node115-action-wire-owned-inventory",
    "RE-010-node115-l1-shared-mapped-inventory",
    "RE-012-node115-node-runtime-function-inventory",
    "RE-008-node115-consensus-mapped-inventory",
    "RE-001-node115-function-owners",
)


def pinned():
    def contents(path):
        return subprocess.check_output(["git", "show", f"{PIN}:{path}"], cwd=REPO)
    source = contents(SOURCE.relative_to(REPO))
    need(source == SOURCE.read_bytes(), "chain_ext version")
    out = []
    for name in INVENTORIES:
        filename = "double-claims.tsv" if name.endswith("function-owners") else "inventory.tsv"
        path = f"research/work-items/{name}/{filename}"
        data = contents(path)
        starts = POLLS+EXECS+LAUNCH if name == INVENTORIES[4] else POLLS
        rows = [s for s in data.decode().splitlines() if s.split("\t")[0] in set(map(hex, starts))]
        out.append(dict(path=path, sha256=sha(data), lines=rows))
    return dict(commit=PIN, chain_ext=sha(source), sources=out)


def ownership(path, identities):
    doc = json.loads(path.read_bytes())
    need(doc["commit"] == PIN and doc["chain_ext"] == sha(SOURCE.read_bytes()), "source identity")
    need(len(doc["sources"]) == 7, "ownership sources count")
    mapped, actions, owned, shared, runtime, residual, earlier = (f["lines"] for f in doc["sources"])
    need(len(mapped) == 2 and not actions and not owned and not shared, "citation-only inventory")
    need(len(runtime) == 6 and len(residual) == 1 and len(earlier) == 2, "ownership records")
    for group in (mapped, runtime, residual, earlier):
        for line in group:
            addr, end, length, *_ = line.split("\t")
            d = identities[int(addr,16)]
            need(d["end"] == int(end,16) and d["bytes"] == int(length), "pinned FDE")
    for i, start in enumerate(POLLS):
        need(mapped[i].startswith(hex(start)+"\t") and
             mapped[i].endswith("src_cited:src/l1-shared/src/chain_ext.rs"), "mapped reason")
        need("component:node-runtime" in earlier[i], "earlier lead")
        locs = identities[start]["locations"]
        locations = lambda name: sum(v.startswith(name) for v in locs)
        need(locations("node/src/") == 17 and locations("info_server/src/") == 6+i,
             "poller location counts")
    need(all("\tB\town-location-majority\t" in line and "component:node-runtime" in line
             for line in runtime), "runtime selection")
    return sha(path.read_bytes())


def analyze(c, compiled):
    selected = POLLS+EXECS+LAUNCH
    identities = {start:c.summary(start) for start in selected}
    observations, calls = pair.whole(c)
    references = pair.xrefs(c)
    result = dict(target=DIGEST, provenance=ownership(HERE/"inventory.json", identities),
                  fdes=identities, cross_references=references, calls_sha256=sha(calls),
                  whole=observations, guard=pair.guards(c), states=states.states(c),
                  rust=typed_gate.inspect(c))
    drops = cache.report(c, compiled, references["references"])
    return result, calls, drops


def files(result, calls, drops):
    return {HERE/"pollers.json":encode(result), HERE/"calls.tsv":calls, cache.RECORDS:encode(drops)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, help="fresh cache build directory")
    parser.add_argument("--pin", action="store_true", help="also re-extract inventory rows from Git")
    parser.add_argument("--write", action="store_true", help="regenerate this packet only")
    parser.add_argument("--candidate", action="store_true", help="write unregistered shard under work/")
    options = parser.parse_args()
    if options.pin:
        data = encode(pinned())
        path = HERE/"inventory.json"
        if options.write:
            path.write_bytes(data)
        need(path.read_bytes() == data, "pinned inventories")
    compiled = cache.compiler(options.objects, options.write)
    result, calls, drops = analyze(Capture(), compiled)
    for path, data in files(result,calls,drops).items():
        if options.write:
            path.write_bytes(data)
        need(path.read_bytes() == data, path.name+" drift")
        print(path.name, len(data), sha(data))
    print("target", result["target"])
    for addr in POLLS:
        row = result["fdes"][addr]
        print(hex(addr), row["bytes"], row["instructions"], "locations", len(row["locations"]))
    guard = result["guard"]
    print("guard", guard["instructions"], "identical", guard["identical"],
          "branches", len(guard["branch_indices"]), "calls", len(guard["calls"]))
    for row in result["rust"]["matrices"]:
        print("matrix", row["bytes"], row["matrix_sha256"], "decoded sites", row["decoded_sites"])
    for rec in drops["records"]:
        row = rec["comparison"]
        print("drop", hex(rec["start"]), "raw", row["raw_equal_bytes"], "/", row["bytes"],
              "fixed", row["equal_non_relocation_bytes"], "/", row["non_relocation_bytes"],
              "fields", len(rec["relocations"]))
    if options.candidate:
        path = REPO/"work/candidate-helper.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        data = encode(cache.candidates(drops))
        path.write_bytes(data)
        print(path.name, len(data), sha(data))


if __name__ == "__main__":
    main()
