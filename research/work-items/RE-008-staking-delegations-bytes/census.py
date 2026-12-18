"""One registration for the Delegations byte visitor."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-delegations-bytes-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    row, = records
    assert row["start"] == 0x2fbed60
    assert row["source_body_sha256"] == bodies_sha
    window = dict(id=WINDOW_PREFIX + "2fbed60", target="node115", component="staking",
                  label="Delegations MessagePack byte-sequence visitor (0x2fbed60)",
                  start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
                  source=dict(path=code, encoding="binary", offset=0, length=707, body_sha256=bodies_sha),
                  source_kind="first-party clean-room rebuild", evidence=ev,
                  boundary_basis="Complete #115 FDE, Delegations diagnostic, caller edge, ThinLTO STT_FUNC, CFI and LSDA",
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
