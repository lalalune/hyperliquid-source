"""Register unequal complete extents without masks or aligned credit."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-cstaking-map-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    src, ev = path + "/bodies.bin", path + "/census.json"
    assert [r["start"] for r in records] == [0x182ac30, 0x2fb0a00]
    rows = []
    for r in records:
        a = r["start"]
        rows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", target="node115", component="staking",
            label=f"CStaking MessagePack map visitor ({a:#x})",
            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=0, length=21676, body_sha256=bodies_sha),
            source_kind="first-party clean-room rebuild", evidence=ev,
            boundary_basis="Complete #115 FDE and ThinLTO STT_FUNC, caller, 26 duplicate keys and 17 missing fields",
            comparison_mode="extent-mismatch"))
    return dict(windows=rows, evidence_sha256={src: bodies_sha, ev: census_sha})
