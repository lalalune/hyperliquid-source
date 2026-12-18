"""Register the two longer byte visitors once each."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-vote-map-bytes-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    assert [r["start"] for r in records] == [0x2fc6fe0, 0x2fba770]
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="staking",
            label=f"{row['tag']} MessagePack byte-sequence visitor ({start:#x})",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            source=dict(path=code, encoding="binary", offset=row["source_offset"],
                        length=end-start, body_sha256=row["source_body_sha256"]),
            source_kind="first-party clean-room rebuild", evidence=ev,
            boundary_basis="Complete #115 FDE, record diagnostic, caller, ThinLTO STT_FUNC, CFI and LSDA",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, ev: census_sha})
