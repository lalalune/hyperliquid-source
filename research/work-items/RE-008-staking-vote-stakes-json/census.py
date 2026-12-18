"""Report unequal full extents, without an alignment or shared mask."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-l1-vote-stakes-json-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    row, = records
    assert (row["start"], row["end"]) == (0x1f9ad20, 0x1f9ba38)
    assert row["source_body_sha256"] == bodies_sha
    window = dict(
        id=WINDOW_PREFIX + "1f9ad20", target="node115", component="staking",
        dependency="vendored-crates", start=row["start"], end=row["end"],
        label="serde_json StrRead L1VoteStakes under ActionTracker (0x1f9ad20)",
        target_body_sha256=row["target_body_sha256"], evidence=ev,
        source=dict(path=code, encoding="binary", offset=0, length=3386, body_sha256=bodies_sha),
        source_kind="serde_json 1.0.154 with independent staking model",
        boundary_basis="Full #115 FDE, both ActionTracker calls, complete rustc 1.95.0 ThinLTO symbol",
        comparison_mode="extent-mismatch")
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
