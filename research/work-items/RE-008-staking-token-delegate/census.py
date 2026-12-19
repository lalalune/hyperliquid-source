"""One full TokenDelegate body, excluding its callees."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-token-delegate-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    r, = records
    assert (r["start"], r["end"]) == (0x2c68bb0, 0x2c68e80)
    assert r["placed_sha256"] == r["target_body_sha256"] and bodies_sha == r["source_body_sha256"]
    assert r["nonfield"] == 692 and len(r["relocations"]) == 7
    window = dict(
        id=WINDOW_PREFIX+"2c68bb0", target="node115", component="staking",
        start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        label="TokenDelegate staking request and self-undelegation minimum (0x2c68bb0)",
        source=dict(path=code, encoding="binary", offset=0, length=720, body_sha256=bodies_sha),
        evidence=ev, source_kind="first-party clean-room rebuild",
        boundary_basis="Complete #115 FDE, two direct callers and equal-length rustc 1.95.0 STT_FUNC",
        relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
