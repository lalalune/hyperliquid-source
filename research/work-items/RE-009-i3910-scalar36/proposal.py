"""Emit three identity-preserving substitutions for fp-abci.json. No writes."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items/RE-009-i3910-scalar36")
SUBJECTS = {0x1419900: 172, 0x14199b0: 169, 0x1419d40: 171}


def sha(buf):
    return sha256(buf).hexdigest()


def rows():
    previous = json.loads((HERE/"previous.json").read_bytes())
    report = json.loads((HERE/"comparison.json").read_bytes())
    bodies = (HERE/"placed.bin").read_bytes()
    out, off = [], 0
    for old, r in zip(previous, report["records"], strict=True):
        pc = old["start"]
        size = SUBJECTS[pc]
        raw = bodies[off:off+size]
        if (r["start"], r["end"], r["id"], r["component"], r["source_offset"], r["source_length"],
                r["raw_equal"], r["source_body_sha256"], r["target_body_sha256"], old["target_body_sha256"]) != (
                pc, pc+size, old["id"], "abci", off, size, size, sha(raw), sha(raw), sha(raw)):
            raise ValueError("changed identity or placement")
        if old["component"] != "abci" or old["target"] != "node115" or "dependency" in old or old["end"] != pc+size:
            raise ValueError("unexpected ownership")
        source = dict(path=str(PREFIX/"placed.bin"), offset=off, length=size, encoding="binary", body_sha256=sha(raw))
        row = dict(old, prior_candidate=old, evidence=str(PREFIX/"comparison.json"), source=source)
        del row["relocations"]
        out.append(row)
        off += size
    if [r["start"] for r in out] != list(SUBJECTS) or off != len(bodies) or sha(bodies) != report["placed_sha256"]:
        raise ValueError("wrong scope")
    pins = ("comparison.json", "previous.json", "prediction.json", "placed.bin", "records.json",
            "controls.json", "dispatch.tsv", "objects.json")
    return dict(windows=out, data_windows=[], evidence_sha256={str(PREFIX/f): sha((HERE/f).read_bytes()) for f in pins})


if __name__ == "__main__":
    json.dump(rows(), sys.stdout, indent=2, sort_keys=True)
    print()
