"""Register one rust-alloc specialization for the history prefix, without twin credit."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-history-heights-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, twin = records[:2]
    if (first["start"], first["end"], twin["start"]) != (0x2376960, 0x2376ca2, 0x2366e20):
        raise ValueError("unexpected history collector")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "2376960", component="abci", dependency="rust-alloc", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Vec of borrowed history heights in the live ABCI vote handler (0x2376960)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with matching CFA program",
             source_kind="Rust 1.95.0 alloc on an independent taken height iterator",
             source=dict(path=body, encoding="binary", offset=0, length=834,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
