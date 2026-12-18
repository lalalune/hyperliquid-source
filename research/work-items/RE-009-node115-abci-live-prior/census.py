"""Register only the ABCI live lookup. Keep the L1 twin and its helpers as controls."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-live-prior-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, twin = records[:2]
    if (first["start"], first["end"], twin["start"]) != (0x2baff80, 0x2bb021a, 0x2bafce0):
        raise ValueError("unexpected prior lookup")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "2baff80", component="abci", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Live tracker prior digest lookup before the tag 11 report (0x2baff80)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with equal CFI",
             source_kind="Independent Rust 1.95.0 L1Map lookup with opaque vote values",
             source=dict(path=body, encoding="binary", offset=0, length=666,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
