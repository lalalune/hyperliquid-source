"""One registration for the CValidatorStakes byte visitor."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-validator-stakes-bytes-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    row, = records
    assert row["start"] == 0x2fd5ee0
    assert row["source_body_sha256"] == bodies_sha
    window = dict(id=WINDOW_PREFIX + "2fd5ee0", target="node115", component="staking",
                  label="CValidatorStakes MessagePack byte-sequence visitor (0x2fd5ee0)",
                  start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
                  source=dict(path=code, encoding="binary", offset=0, length=701, body_sha256=bodies_sha),
                  source_kind="first-party clean-room rebuild", evidence=ev,
                  boundary_basis="Complete #115 FDE, CValidatorStakes diagnostic, caller edge, ThinLTO STT_FUNC, CFI and LSDA",
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
