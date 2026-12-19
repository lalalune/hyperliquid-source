"""The three-child group already has a window. Register the record projection visitor."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-record-projection-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, helper = records[:2]
    if (first["start"], first["end"], helper["start"]) != (0x282bd80, 0x282beda, 0x22a0e80):
        raise ValueError("unexpected record visitor")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "282bd80", component="abci", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="ABCI root visitor for a projected triple and a map (0x282bd80)",
             boundary_basis="Complete indexed #115 FDE and matching Rust STT_FUNC with equal unwind program",
             source_kind="Rust 1.95.0 record projection visitor using the two-child root group",
             source=dict(path=body, encoding="binary", offset=0, length=346,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
