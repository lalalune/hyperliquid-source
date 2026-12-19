"""Register one rust-core specialization for the batch reply destructor."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-batch-outcome-drop-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first = records[0]
    if (first["start"], first["end"]) != (0x2781f30, 0x2782097):
        raise ValueError("unexpected batch destructor")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "2781f30", component="abci", dependency="rust-core", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Batch outcome drop in apply_block (0x2781f30)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with matching CFA program",
             source_kind="Rust 1.95.0 core on an independent batch outcome layout",
             source=dict(path=body, encoding="binary", offset=0, length=359,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
