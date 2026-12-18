"""Only the shared envelope is new. The two RawVec helpers are controls."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-action-envelope-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, reserve, grow = records
    if (first["start"], first["end"], reserve["start"], grow["start"]) != (
            0x38d91b0, 0x38d96b8, 0x43bd910, 0x43bd550):
        raise ValueError("unexpected envelope or helpers")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "38d91b0", component="action-wire", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Action envelope bytes for the optional ABCI observer (0x38d91b0)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with matching LSDA",
             source_kind="Independent Rust 1.95.0 envelope with external action payload",
             source=dict(path=body, encoding="binary", offset=0, length=1288,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
