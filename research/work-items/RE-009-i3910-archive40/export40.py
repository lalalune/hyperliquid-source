"""Propose five upgrades, keeping each registered row verbatim as its prior_candidate."""
import json
from pathlib import Path
import sys

from common40 import ARCHIVE, ENTRIES, HERE, SHA, digest, load, require, same


def export():
    previous = load("previous.json")
    proof = load("comparison.json")
    b = (HERE/"placed.bin").read_bytes()
    same((proof["target_sha256"], proof["placed_sha256"], proof["equal"]), (SHA, digest(b), 2333))
    prefix = "research/work-items/"+HERE.name+"/"
    files = {prefix+k: digest((HERE/k).read_bytes()) for k in ("placed.bin", "comparison.json")}
    rows = []
    for (a, n), old, evidence in zip(ENTRIES.items(), previous, proof["windows"], strict=True):
        require("prior_candidate" not in old and old["target"] == "node115", "prior version")
        same((old["start"], old["end"], old["id"]), (a, a+n, evidence["id"]))
        off = evidence["source_offset"]
        sha = digest(b[off:off+n])
        same((evidence["masks"], evidence["equal"], sha), ([], n, old["target_body_sha256"]))
        row = {k: val for k, val in old.items() if k not in
               ("source", "source_kind", "boundary_basis", "relocations", "evidence")}
        description = ("Typed precompile peers, JSON keys and external serializer paths place 18 fields. "
                       "Ten helper bodies differ." if a == ARCHIVE else
                       "Journal, map and const-hex peers place all fields. Runtime CPU state is unobserved.")
        row.update(source=dict(path=prefix+"placed.bin", encoding="binary", offset=off, length=n, body_sha256=sha),
                   source_kind="Rust 1.95.0 ThinLTO ET_REL with independent #115 placements",
                   boundary_basis=("Equal compiler STT_FUNC and full #115 FDE, CIE and unwind header. "
                                   "All five writer bodies hidden. "+description),
                   evidence=prefix+"comparison.json", prior_candidate=old)
        rows.append(row)
    return dict(windows=rows, evidence_sha256=files)


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    result = export()
    (out/"replacements.json").write_text(json.dumps(result, indent=2)+"\n")
    (out/"evidence_sha256.json").write_text(json.dumps(result["evidence_sha256"], indent=2)+"\n")
    for r in result["windows"]:
        print(r["id"], r.get("dependency", r["component"]), r["source"]["length"], r["source"]["body_sha256"])
