"""Emit replacement candidates. Never open the live registries for writing."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
HOME = Path("research/work-items/RE-009-i3910-retries34")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def source(name, start, n):
    raw = (HERE / name).read_bytes()[start:start+n]
    if len(raw) != n:
        raise ValueError("short source")
    return dict(path=str(HOME/name), encoding="binary", offset=start, length=n, body_sha256=sha(raw))


def rows():
    prior = json.loads((HERE / "previous.json").read_bytes())
    proof = json.loads((HERE / "comparison.json").read_bytes())
    evidence = str(HOME / "comparison.json")
    code, data = [], []
    for old, row in zip(prior, proof["records"], strict=True):
        lo, n = row["start"], row["end"]-row["start"]
        src = source("placed.bin", row["source_offset"], n)
        if (old["start"], old["end"], old["component"], old["target_body_sha256"], old["target"]) != (
                lo, lo+n, "foundation", src["body_sha256"], "node115"):
            raise ValueError("identity drift")
        record = dict(old, source=src, evidence=evidence, prior_candidate=old,
                      source_kind="Rust 1.95.0 post-ThinLTO function, independently bound ELF references",
                      boundary_basis=f"Linux #115 full FDE, matching STT_FUNC, {len(row['fields'])} external "
                                     f"fields, {len(row['sites'])} exception rows. Shared Foundation helper.")
        del record["relocations"]
        code.append(record)
        if lo != 0x1563fc0:
            continue
        for key, section, title in (("index", ".eh_frame_hdr", "unwind search row"),
                                    ("fde", ".eh_frame", "frame description entry"),
                                    ("lsda", ".gcc_except_table", "exception table without padding")):
            r = row["metadata"][key]
            address, length = r["address"], r["data_size"]
            src = source("gate-unwind.bin", r["data_source_offset"], length)
            if src["body_sha256"] != sha(bytes.fromhex(r["bytes_hex"])[:length]):
                raise ValueError("wrong gate metadata")
            data.append(dict(id=f"node115-foundation-cleanup-{key}-{address:x}", component="foundation",
                             target="node115", section=section, address=address, size=length, source=src,
                             label=f"AwsName directory gate {title} ({address:#x})",
                             source_kind="Rust 1.95.0 unwind metadata and independently linked search row",
                             boundary_basis="Compiler object lengths and neighboring unmeasured unwind rows. "
                                            "Gate FDE, LSDA and index row withheld together.",
                             target_body_sha256=src["body_sha256"], evidence=evidence, relocations=None))
    if len(code) != 3 or [r["size"] for r in data] != [8, 56, 15]:
        raise ValueError("wrong proposal extent")
    paths = ["comparison.json", "controls.json", "records.json", "previous.json", "placed.bin", "gate-unwind.bin"]
    return dict(windows=code, data_windows=data,
                evidence_sha256={str(HOME / name): sha((HERE / name).read_bytes()) for name in paths})


if __name__ == "__main__":
    json.dump(rows(), sys.stdout, indent=2, sort_keys=True)
    print()
