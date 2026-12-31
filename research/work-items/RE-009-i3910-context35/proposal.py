"""Emit two replacements for the existing records. No registry writes."""
import json
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items/RE-009-i3910-context35")


def sha(raw):
    return sha256(raw).hexdigest()


def rows():
    previous = json.loads((HERE/"previous.json").read_bytes())
    report = json.loads((HERE/"comparison.json").read_bytes())
    bodies = (HERE/"placed.bin").read_bytes()
    out = []
    for i, (prior, rec) in enumerate(zip(previous, report["records"], strict=True)):
        pc, off = prior["start"], rec["source_offset"]
        raw = bodies[off:off+748]
        if (rec["start"], rec["id"], off, rec["raw_after"], prior["end"], prior["component"],
                prior["dependency"], prior["target"], prior["target_body_sha256"], rec["target_sha256"]) != (
                pc, prior["id"], 748*i, 748, pc+748, "evm", "rust-core", "node115", sha(raw), sha(raw)):
            raise ValueError("changed scope or source")
        source = dict(path=str(PREFIX/"placed.bin"), offset=off, length=748, encoding="binary", body_sha256=sha(raw))
        row = dict(prior, source=source, evidence=str(PREFIX/"comparison.json"), prior_candidate=prior,
                   label=f"EVM signed transaction destructor, shared Rust drop glue ({pc:#x})",
                   source_kind="Rust 1.95.0 post-ThinLTO STT_FUNC, 31 independently placed ELF operands",
                   boundary_basis="Complete Linux #115 FDE, matching compiler extent, CFI, exception table and "
                                  "indexed callers. Both transaction bodies withheld together.")
        del row["relocations"]
        out.append(row)
    if len(out) != 2 or len(bodies) != 1496 or sha(bodies) != report["placed_sha256"]:
        raise ValueError("proposal count or digest")
    pins = ("comparison.json", "previous.json", "objects.json", "prediction.json", "records.json",
            "controls.json", "placed.bin", "storage.tsv", "without-core.json")
    return dict(windows=out, data_windows=[],
                evidence_sha256={str(PREFIX/f): sha((HERE/f).read_bytes()) for f in pins})


if __name__ == "__main__":
    json.dump(rows(), sys.stdout, indent=2, sort_keys=True)
    print()
