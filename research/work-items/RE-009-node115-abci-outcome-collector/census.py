"""Register one rust-alloc specialization for the apply_block outcome projection."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-outcome-collector-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first = records[0]
    if (first["start"], first["end"]) != (0x236eaa0, 0x236f453):
        raise ValueError("unexpected outcome collector")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "236eaa0", component="abci", dependency="rust-alloc", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Vec of owned round outcomes in apply_block (0x236eaa0)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with matching CFA program",
             source_kind="Rust 1.95.0 alloc on an independent owning ring or tree iterator",
             source=dict(path=body, encoding="binary", offset=0, length=2483,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
