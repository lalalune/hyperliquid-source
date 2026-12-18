"""One rmp-serde dependency window reached by the CStaking proposal map."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-proposal-key-"
START, CALLEE = 0x17c73a0, 0x1a03ff0


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row["start"] == START and row["end"] == START + 847
    assert row["source_body_sha256"] == bodies_sha
    assert row["target_body_sha256"] == row["placed_sha256"]
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    window = dict(id=WINDOW_PREFIX + "17c73a0", target="node115", component="foundation",
                  dependency="vendored-crates", label="rmp-serde 1.3.0 deserialize_newtype_struct for 32-byte proposal keys",
                  start=START, end=row["end"], target_body_sha256=row["target_body_sha256"],
                  source=dict(path=code, encoding="binary", offset=0, length=847, body_sha256=bodies_sha),
                  source_kind="vendored-crate rebuild", evidence=ev,
                  boundary_basis="Complete #115 FDE, L1TxHash call from proposal map, rustc 1.95.0 STT_FUNC and CFI",
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
