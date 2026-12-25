"""Keep the aligned StrRead wrapper separate from the unmatched visitor."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-json-restore-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    body = D + "/bodies.bin"
    record = D + "/census.json"
    outer, inner = records
    if (outer["start"], outer["end"], outer["source_offset"], len(outer["relocations"])) != (
            0x1d74270, 0x1d743e0, 0, 10):
        raise ValueError("unexpected wrapper")
    if (inner["start"], inner["source_length"], inner["target_length"]) != (0x1f3d760,2112,2115):
        raise ValueError("unexpected visitor")
    windows = [
        dict(id=WINDOW_PREFIX+"1d74270", component="abci", dependency="vendored-crates", target="node115",
             start=outer["start"], end=outer["end"], target_body_sha256=outer["target_body_sha256"],
             label="serde_json StrRead from_trait for AbciStateDe (0x1d74270)",
             boundary_basis="Complete #115 FDE, rustc STT_FUNC and equal CFI",
             source_kind="Rust 1.95.0 serde_json and boxed state layout probe",
             source=dict(path=body, encoding="binary", offset=0, length=368,
                         body_sha256=outer["source_body_sha256"]),
             evidence=record, relocations=dict(path=record, pointer=["records",0,"relocations"])),
        dict(id=WINDOW_PREFIX+"1f3d760", component="abci", target="node115",
             start=inner["start"], end=inner["start"]+2115, target_body_sha256=inner["target_sha256"],
             comparison_mode="extent-mismatch", evidence=record,
             label="AbciStateDe JSON exchange map and sequence visitor (0x1f3d760)",
             boundary_basis="Complete #115 FDE and rustc STT_FUNC, unequal lengths",
             source_kind="Rust 1.95.0 derived state visitor with Exchange layout witness",
             source=dict(path=body, encoding="binary", offset=368, length=2112,
                         body_sha256=inner["source_sha256"]))]
    return dict(windows=windows, evidence_sha256={body:bodies_sha, record:census_sha})
