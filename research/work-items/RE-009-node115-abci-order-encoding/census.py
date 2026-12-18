"""Only the shared Order is new. The two RawVec helpers are controls."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-order-encoding-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, reserve, grow = records
    if (first["start"], first["end"], reserve["start"], grow["start"]) != (
            0x37b97a0, 0x37b9b9d, 0x43bd910, 0x43bd550):
        raise ValueError("unexpected Order or helpers")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "37b97a0", component="action-wire", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Order grouping and builder encoding for the optional ABCI observer (0x37b97a0)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with matching LSDA",
             source_kind="Independent Rust 1.95.0 Order framing with external row encoder",
             source=dict(path=body, encoding="binary", offset=0, length=1021,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
