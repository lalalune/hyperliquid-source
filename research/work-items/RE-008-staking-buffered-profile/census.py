"""Two serde ContentDeserializer specializations. Exclude all other hits."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-buffered-profile-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    windows = []
    for j, (row, (start, size, error)) in enumerate(zip(
            records, [(0x2012290, 6327, "serde_json"), (0x20ac350, 7689, "rmp_serde")], strict=True)):
        assert row["start"] == start and row["end"] == start+size
        assert error in row["symbol"] and row["target_body_sha256"] == row["placed_sha256"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="staking",
            dependency="vendored-crates", start=start, end=start+size,
            label=f"serde ContentDeserializer CValidatorProfile with {error} error ({start:#x})",
            target_body_sha256=row["target_body_sha256"], evidence=ev,
            source=dict(path=code, encoding="binary", offset=row["source_offset"], length=size,
                        body_sha256=row["source_body_sha256"]),
            source_kind="serde 1.0.229 with independent staking model",
            boundary_basis="Full #115 FDE, two caller edges, rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA",
            relocations=dict(path=ev, pointer=["records", j, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, ev: census_sha})
