"""Registration for the single assets-owned constructor."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
WINDOW_PREFIX = "node115-re004-capped-spot-order-"
VA, SIZE = 0x449BD50, 470


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r["start"] == VA and r["end"] == VA + SIZE and r["comparison"]["relocation_qualified"]
    assert r["source_body_sha256"] == bodies_sha
    code, evidence = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX + format(VA, "x"), label="Capped spot order constructor (0x449bd50)",
             component="assets", target="node115", start=VA, end=VA + SIZE,
             target_body_sha256=r["target_body_sha256"],
             source=dict(path=code, offset=0, length=SIZE, encoding="binary", body_sha256=bodies_sha),
             source_kind="first-party clean-room rebuild",
             boundary_basis="Exact node #115 .text FDE and rustc STT_FUNC, CFI and LSDA checked",
             evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={code: bodies_sha, evidence: census_sha})
