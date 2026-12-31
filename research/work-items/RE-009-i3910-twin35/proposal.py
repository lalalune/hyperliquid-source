"""Return the exact-copies shard replacements. No registry is modified."""
import json
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items/RE-009-i3910-twin35")


def sha(blob):
    return sha256(blob).hexdigest()


def rows():
    old = json.loads((HERE/"previous.json").read_bytes())
    comparison = json.loads((HERE/"comparison.json").read_bytes())
    placed = (HERE/"placed.bin").read_bytes()
    result = []
    for i, (p, measured) in enumerate(zip(old, comparison["records"], strict=True)):
        pc = p["start"]
        if (p["id"], p["component"], p["dependency"], p["target"], p["end"], measured["start"],
                measured["raw_after"], measured["target_sha256"], sha(placed[16*i:16*i+16])) != (
                f"node115-xcopy-{pc:x}", "storage", "rust-core", "node115", pc+16, pc,
                16, p["target_body_sha256"], p["target_body_sha256"]):
            raise ValueError("shard identity or body drift")
        name = ("ParseIntError", "SystemTimeError and MessageError<&str>")[i]
        source = dict(path=str(PREFIX/"placed.bin"), offset=16*i, encoding="binary",
                      length=16, body_sha256=p["target_body_sha256"])
        row = dict(p, source=source, evidence=str(PREFIX/"comparison.json"), prior_candidate=p,
                   label=f"Shared anyhow ErrorImpl drop glue for {64+8*i}-byte boxes including {name} ({pc:#x})",
                   source_kind="rustc 1.95.0 post-ThinLTO STT_FUNC, direct tail jump placed from independent "
                               "constructor and destruction callbacks in the same ErrorVTable graph",
                   boundary_basis="Whole Linux #115 FDE, complete Rust STT_FUNC, adjacent exterior index "
                                  "bounds and boxed Error and Display table entries. Shared Rust dependency.")
        del row["relocations"]
        result.append(row)
    files = ("previous.json", "objects.json", "comparison.json", "prediction.json", "controls.json",
             "records.json", "placed.bin")
    if len(result) != 2 or len(placed) != 32:
        raise ValueError("proposal cardinality")
    return dict(windows=result, data_windows=[],
                evidence_sha256={str(PREFIX/f): sha((HERE/f).read_bytes()) for f in files})


if __name__ == "__main__":
    json.dump(rows(), sys.stdout, indent=2, sort_keys=True)
    print()
