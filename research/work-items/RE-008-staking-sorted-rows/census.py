"""RE-008 #3928. Shared map constructors, no aligned credit."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-sorted-rows-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    src, ev = path + "/bodies.bin", path + "/census.json"
    assert [r["start"] for r in records] == [0x2d9e2f0, 0x2da69a0]
    windows = []
    for r in records:
        a = r["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", target="node115", component="foundation",
            label=f"L1Map::from_unique_rows for {r['label']} ({a:#x})",
            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["source_length"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild", evidence=ev,
            boundary_basis="Complete #115 FDE, decoded CStaking reader chain and ThinLTO STT_FUNC",
            comparison_mode="extent-mismatch"))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})
