"""Register one canonical sysroot body. Its replay twin remains evidence only."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-replay-keys-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    first, twin = records
    if (first["start"], first["end"], twin["start"]) != (0x5b71f70, 0x5b722b8, 0x5ba1640):
        raise ValueError("wrong replay key collector")
    record = D + "/census.json"
    source = D + "/bodies.bin"
    w = dict(id=WINDOW_PREFIX + "5b71f70", component="abci", dependency="rust-alloc",
             target="node115", label="alloc Vec::from_iter over digest keys in the ABCI replay tracker",
             source_kind="rustc 1.95.0 sysroot alloc over the independent L1Map iterator",
             start=first["start"], end=first["end"], target_body_sha256=first["target_body_sha256"],
             evidence=record, boundary_basis="Complete #115 indexed FDE and object STT_FUNC",
             source=dict(path=source, encoding="binary", offset=0, length=840, body_sha256=bodies_sha),
             relocations=dict(path=record, pointer=["relocations"]))
    return dict(windows=[w], evidence_sha256={record: census_sha, source: bodies_sha})
