"""Emit a record replacement and additional evidence digests for the coordinator. No registry writes."""
from pathlib import Path
import json
import sys

from model38 import ENTRY, HERE, LENGTH, SHA, digest, load, require


def main():
    old = load(HERE/"previous.json")
    placed = (HERE/"placed.bin").read_bytes()
    result = load(HERE/"comparison.json")
    require(result["target_sha256"] == SHA and old["start"] == ENTRY and old["end"] == ENTRY+LENGTH
            and digest(placed) == result["placed_sha256"] == old["target_body_sha256"]
            and result["equal"] == LENGTH and result["masks"] == [] and result["fields"] == 83,
            "placement has not been verified")
    prefix = "research/work-items/"+HERE.name+"/"
    files = {prefix+file: digest((HERE/file).read_bytes()) for file in ("placed.bin", "comparison.json")}
    row = {k: v for k, v in old.items() if k not in ("source", "source_kind", "relocations", "evidence", "boundary_basis")}
    row.update(source=dict(path=prefix+"placed.bin", encoding="binary", offset=0, length=LENGTH,
                           body_sha256=digest(placed)), evidence=prefix+"comparison.json",
               source_kind="Rust 1.95.0 archive EvmTxLookup reader from one ThinLTO link with 83 independent placements",
               boundary_basis=("Full #115 FDE, symbol, CIE, CFA and exception table. With all reader text hidden, "
                               "compiled peers, jump tables, data, visitor types and a retained-use assumption "
                               "predict the 83 operands. All immediate references also pass in one compiler link."),
               prior_candidate=old)
    root = Path(sys.argv[1])
    root.mkdir(parents=True, exist_ok=True)
    (root/"replacements.json").write_text(json.dumps(dict(windows=[row], evidence_sha256=files), indent=2)+"\n")
    (root/"evidence_sha256.json").write_text(json.dumps(files, indent=2)+"\n")
    print(old["id"], old["component"], "+321, 5436/5436, zero remaining text masks")


if __name__ == "__main__":
    main()
