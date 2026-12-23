"""Only the alloc collector, excluding already registered predicate and map."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-archive-collector-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    start, end = 0x3d71420, 0x3d715dc
    if (row["source_offset"] != 0 or (row["start"], row["end"], row["hits"]) != (start, end, [start])
            or not row["comparison"]["relocation_qualified"]
            or row["source_body_sha256"] != bodies_sha or len(row["relocations"]) != 7):
        raise ValueError("collector evidence")
    code, record = D + "/bodies.bin", D + "/census.json"
    window = dict(
        id=WINDOW_PREFIX + "3d71420", target="node115", component="abci", dependency="rust-alloc",
        start=start, end=end, target_body_sha256=row["target_body_sha256"],
        label="Vec::from_iter over checkpoint rows filtered by decimal archive names (0x3d71420)",
        boundary_basis="Whole indexed .text FDE vs Rust STT_FUNC, caller, CFI and LSDA",
        source_kind="Rust 1.95.0 alloc SpecFromIterNested with the ABCI archive height predicate",
        source=dict(path=code, encoding="binary", offset=0, length=end-start, body_sha256=bodies_sha),
        evidence=record, relocations=dict(path=record, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code:bodies_sha, record:census_sha})
