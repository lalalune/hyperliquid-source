"""RE-008 #3928, alternate Proposal binary sequence. Static objects only."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-staking-proposal-bin-"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r["start"] == 0x480c840 and r["end"] == 0x480cfc4
    assert r["source_body_sha256"] == bodies_sha and r["placed_sha256"] == r["target_body_sha256"]
    path = "research/work-items/" + HERE.name
    code, ev = path + "/bodies.bin", path + "/census.json"
    row = dict(id=WINDOW_PREFIX+"480c840", component="staking", target="node115",
               label="Proposal MessagePack byte visitor with inline weight (0x480c840)",
               start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
               source=dict(path=code, encoding="binary", offset=0, length=1924, body_sha256=bodies_sha),
               source_kind="first-party clean-room Rust rebuild", evidence=ev,
               boundary_basis="Full #115 FDE, Proposal diagnostic, caller, ThinLTO STT_FUNC, CFI and LSDA",
               relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={code: bodies_sha, ev: census_sha})
