"""Register the single exchange field wrapper."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-live-exchange-json-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first = records[0]
    if (first["start"], first["end"]) != (0x22ebc70, 0x22ebdbd) or first["hits"] != [0x22ebc70]:
        raise ValueError("unexpected exchange writer")
    body = D + "/bodies.bin"
    record = D + "/census.json"
    w = dict(id=WINDOW_PREFIX + "22ebc70", component="abci", target="node115",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             label="Pretty exchange field writer (0x22ebc70)",
             boundary_basis="Complete indexed #115 FDE and Rust STT_FUNC with matching CFA program",
             source_kind="Rust 1.95.0 Serialize derive and PrettyFormatter adapter",
             source=dict(path=body, encoding="binary", offset=0, length=333,
                         body_sha256=first["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["models", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={body: bodies_sha, record: census_sha})
