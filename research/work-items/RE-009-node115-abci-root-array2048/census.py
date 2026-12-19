"""The two-child group already has a window. Register the fixed array visitor."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-root-array2048-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, helper = records
    if (first["start"], first["end"], helper["start"]) != (0x3716040, 0x3716277, 0x41ae280):
        raise ValueError("unexpected root array visitor")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "3716040", component="abci", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="ABCI root visitor for 2048 byte leaves and a length child (0x3716040)",
             boundary_basis="Complete indexed #115 FDE and matching Rust STT_FUNC with equal unwind program",
             source_kind="Rust 1.95.0 fixed array visitor using the two-child root group",
             source=dict(path=body, encoding="binary", offset=0, length=567,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
