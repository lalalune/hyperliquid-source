"""Four replacements for existing Foundation/rust-std subjects. No registry writes."""
import json
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items/RE-009-i3910-buf36")
SUBJECTS = {0x2337a10: 482, 0x41d42a0: 482, 0x4779700: 442, 0x582c410: 442}


def sha(raw):
    return sha256(raw).hexdigest()


def rows():
    previous = json.loads((HERE/"previous.json").read_bytes())
    report = json.loads((HERE/"comparison.json").read_bytes())
    bodies = (HERE/"placed.bin").read_bytes()
    result, off = [], 0
    for prior, rec in zip(previous, report["records"], strict=True):
        pc = prior["start"]
        n = SUBJECTS[pc]
        raw = bodies[off:off+n]
        if (rec["start"], rec["id"], rec["source_offset"], rec["raw_after"], prior["end"],
                prior["component"], prior["dependency"], prior["target"], prior["target_body_sha256"],
                rec["target_sha256"]) != (
                pc, prior["id"], off, n, pc+n, "foundation", "rust-std", "node115", sha(raw), sha(raw)):
            raise ValueError("changed identity or body")
        source = dict(path=str(PREFIX/"placed.bin"), offset=off, length=n, encoding="binary", body_sha256=sha(raw))
        row = dict(prior, source=source, evidence=str(PREFIX/"comparison.json"), prior_candidate=prior,
                   label=f"Rust standard library BufWriter file destructor ({pc:#x})",
                   source_kind="rustc 1.95.0 ThinLTO ET_REL, 17 externally predicted operands",
                   boundary_basis="Complete Linux #115 FDE with exact CFI, LSDA and independent compiler extent. "
                                  "Four bodies and their unwind records withheld together.")
        del row["relocations"]
        result.append(row)
        off += n
    if {row["start"] for row in result} != set(SUBJECTS) or off != len(bodies) or sha(bodies) != report["placed_sha256"]:
        raise ValueError("proposal scope")
    pins = ("comparison.json", "previous.json", "objects.json", "prediction.json", "records.json",
            "controls.json", "placed.bin", "storage.tsv")
    return dict(windows=result, data_windows=[], evidence_sha256={str(PREFIX/f): sha((HERE/f).read_bytes()) for f in pins})


if __name__ == "__main__":
    json.dump(rows(), sys.stdout, indent=2, sort_keys=True)
    print()
