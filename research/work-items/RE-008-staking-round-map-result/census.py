"""The Result cleanup belongs to rust-core. Only its complete FDE is new."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-round-map-result-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    r, = records
    assert r["start"] == 0x2dee470 and r["end"] == 0x2dee59c
    assert r["placed_sha256"] == r["target_body_sha256"] and bodies_sha == r["source_body_sha256"]
    assert r["nonfield"] == 272 and len(r["relocations"]) == 7
    window = dict(
        id=WINDOW_PREFIX+"2dee470", target="node115", component="staking", dependency="rust-core",
        start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        label="core drop_in_place of round-to-set map Result (0x2dee470, inferred types)",
        source=dict(path=code, encoding="binary", offset=0, length=300, body_sha256=bodies_sha),
        evidence=ev, source_kind="rustc 1.95.0 sysroot with independent staking model",
        boundary_basis="Complete #115 FDE, four round map cleanup callers, two ThinLTO builds, CIE, CFI and LSDA",
        relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
