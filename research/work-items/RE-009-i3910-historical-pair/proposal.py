"""Print two in-place Foundation candidates and one optional disjoint .rodata row. No registry writes."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items") / HERE.name


def sha(b):
    return hashlib.sha256(b).hexdigest()


def source(name, offset, length):
    raw = (HERE / name).read_bytes()[offset:offset+length]
    if len(raw) != length:
        raise ValueError("short source")
    return dict(path=str(PREFIX/name), encoding="binary", offset=offset, length=length, body_sha256=sha(raw))


def rows():
    old = json.loads((HERE/"previous.json").read_bytes())
    comparison = json.loads((HERE/"comparison.json").read_bytes())
    evidence = str(PREFIX/"comparison.json")
    code = []
    for prior, record in zip(old, comparison["records"], strict=True):
        lo, n, w = prior["start"], prior["end"]-prior["start"], record["stride"]
        src = source("placed.bin", record["source_offset"], n)
        if (lo, n, prior["target_body_sha256"], prior["component"], prior.get("dependency")) != (
                record["start"], 1872, src["body_sha256"], "foundation", None):
            raise ValueError("prior identity")
        row = dict(prior, prior_candidate=prior, source=src, evidence=evidence,
                   label=f"Foundation L1Map::insert with String key and {w}-byte snapshot element model ({lo:#x})",
                   source_kind="Rust 1.95.0 rlib, whole post-ThinLTO function with independent same-image bindings",
                   boundary_basis="Linux #115 .text FDE and complete STT_FUNC agree. Both workers, 25 relocation "
                                  "fields, exact exception table and CFI checked. Nominal types remain inferred.")
        del row["relocations"]
        code.append(row)
    addr = int(comparison["evidence"]["constants"]["selected_path"], 16)
    src = source("entry.bin", 0, 25)
    data = dict(id=f"node115-foundation-l1-map-entry-path-{addr:x}", target="node115", component="foundation",
                label="L1Map panic path base/src/l1_map/entry.rs with NUL terminator", section=".rodata",
                address=addr, size=25, target_body_sha256=src["body_sha256"], source=src, evidence=evidence,
                source_kind="Complete Rust 1.95.0 .rodata.str1.1 section behind the 64:17 entry Location")
    pins = {str(PREFIX/name): sha((HERE/name).read_bytes()) for name in (
        "placed.bin", "entry.bin", "comparison.json", "records.json", "controls.json", "previous.json")}
    return dict(windows=code, data_windows=[data], evidence_sha256=pins)


if __name__ == "__main__":
    json.dump(rows(), sys.stdout, indent=2)
    print()
