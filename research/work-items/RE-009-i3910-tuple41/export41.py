"""Only produce a proposal in separate scratch. Registry ownership is unchanged."""
from pathlib import Path
import json
import sys

from model41 import ENTRIES, HERE, SHA, digest, load, require, same

ROLES = {
    "quote.inner": "shlex QuoteError TypeId",
    "quote.outer": "anyhow ErrorImpl of shlex QuoteError TypeId",
    "message.inner": "anyhow MessageError<String> TypeId",
    "message.outer": "anyhow ErrorImpl of MessageError<String> TypeId",
    "format.boxed": "anyhow object_boxed for fmt::Error",
    "integer.boxed": "anyhow object_boxed for TryFromIntError",
    "description": "default Error::description",
    "format.debug": "fmt::Error Debug with ordered disjoint literal peers",
    "string.display": "String Display argument for Formatter::pad",
    "io.display": "borrowed io::Error Display argument",
}


def export():
    previous = load("previous.json")
    report = load("comparison.json")
    placed = (HERE/"placed.bin").read_bytes()
    same((report["target_sha256"], report["placed_sha256"], report["equal"], report["references"]),
         (SHA, digest(placed), 223, 14))
    prefix = "research/work-items/"+HERE.name+"/"
    hashes = {prefix+k: digest((HERE/k).read_bytes()) for k in ("placed.bin", "comparison.json")}
    windows = []
    for (a, n), prior, measured in zip(ENTRIES.items(), previous, report["windows"], strict=True):
        require("prior_candidate" not in prior and prior["component"] == "foundation"
                and prior["dependency"] and prior["target"] == "node115", "historical scope")
        same((prior["start"], prior["end"], prior["id"]), (a, a+n, measured["id"]))
        off = measured["source_offset"]
        sha = digest(placed[off:off+n])
        same((measured["masks"], measured["equal"], sha), ([], n, prior["target_body_sha256"]))
        row = {k: value for k, value in prior.items() if k not in
               ("source", "source_kind", "boundary_basis", "relocations", "evidence")}
        role = ROLES[measured["role"]]
        row.update(source=dict(path=prefix+"placed.bin", encoding="binary", offset=off, length=n, body_sha256=sha),
                   source_kind="Rust 1.95.0 ThinLTO ET_REL with independent #115 placements",
                   boundary_basis=("Complete STT_FUNC, FDE, CIE and header. All fourteen bodies hidden together. "
                                   "Compiler role inferred from independent users and data. "+role+"."),
                   evidence=prefix+"comparison.json", prior_candidate=prior)
        windows.append(row)
    return dict(windows=windows, evidence_sha256=hashes)


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    result = export()
    (out/"replacements.json").write_text(json.dumps(result, indent=2)+"\n")
    (out/"evidence_sha256.json").write_text(json.dumps(result["evidence_sha256"], indent=2)+"\n")
    for r in result["windows"]:
        print(r["id"], r["dependency"], r["source"]["length"], r["source"]["body_sha256"])
