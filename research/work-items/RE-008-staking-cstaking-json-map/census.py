"""Report unequal full extents, without an alignment or shared mask."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-cstaking-json-map-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    row, = records
    assert (row["start"], row["end"]) == (0x1d793e0, 0x1d7f619)
    assert row["source_body_sha256"] == bodies_sha
    window = dict(
        id=WINDOW_PREFIX + "1d793e0", target="node115", component="staking",
        start=row["start"], end=row["end"],
        label="CStaking visit_map for serde_json StrRead (0x1d793e0)",
        target_body_sha256=row["target_body_sha256"], evidence=ev,
        source=dict(path=code, encoding="binary", offset=0, length=25717, body_sha256=bodies_sha),
        source_kind="independent Rust CStaking serde visitor",
        boundary_basis="Full #115 FDE, caller 0x1e91f0b, complete rustc 1.95.0 ThinLTO symbol",
        comparison_mode="extent-mismatch")
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
