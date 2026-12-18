"""One complete PendingWithdrawals reader. No helper credit."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-pending-json-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    row, = records
    start, size = 0x1ea05e0, 5146
    assert row["start"] == start and row["end"] == start+size
    assert "18PendingWithdrawals" in row["symbol"] and row["target_body_sha256"] == row["placed_sha256"]
    window = dict(
        id=WINDOW_PREFIX + f"{start:x}", target="node115", component="staking",
        dependency="vendored-crates", start=start, end=start+size,
        label=f"serde_json StrRead deserialize_struct for PendingWithdrawals ({start:#x})",
        target_body_sha256=row["target_body_sha256"], evidence=ev,
        source=dict(path=code, encoding="binary", offset=row["source_offset"], length=size,
                    body_sha256=row["source_body_sha256"]),
        source_kind="serde_json 1.0.154 with independent staking model",
        boundary_basis="Full #115 FDE, two caller edges, rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA",
        relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
