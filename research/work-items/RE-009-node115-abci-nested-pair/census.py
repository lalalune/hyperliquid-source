"""The three-child group already has a window. Register the nested pair visitor."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-nested-pair-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, helper = records[:2]
    if (first["start"], first["end"], helper["start"]) != (0x24578e0, 0x2457a45, 0x2607560):
        raise ValueError("unexpected nested visitor")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "24578e0", component="abci", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="ABCI root visitor for two groups of nine and three children (0x24578e0)",
             boundary_basis="Complete indexed #115 FDE and matching Rust STT_FUNC with equal unwind program",
             source_kind="Rust 1.95.0 nested pair visitor using the three-child root group",
             source=dict(path=body, encoding="binary", offset=0, length=357,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
