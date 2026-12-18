"""Register only Staking. EpochState is already in the foundation shard."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-parent-epoch-json-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    staking, epoch = records
    assert epoch["start"] == 0x1f31850 and epoch["context_source"].endswith("epoch-default/bodies.bin")
    start, size = 0x1ea22a0, 8548
    assert staking["start"] == start and staking["end"] == start+size
    assert "7Staking" in staking["symbol"] and staking["target_body_sha256"] == staking["placed_sha256"]
    window = dict(
        id=WINDOW_PREFIX + f"{start:x}", target="node115", component="staking",
        dependency="vendored-crates", start=start, end=start+size,
        label=f"serde_json StrRead deserialize_struct for Staking ({start:#x})",
        target_body_sha256=staking["target_body_sha256"], evidence=ev,
        source=dict(path=code, encoding="binary", offset=staking["source_offset"], length=size,
                    body_sha256=staking["source_body_sha256"]),
        source_kind="serde_json 1.0.154 with independent staking model",
        boundary_basis="Full #115 FDE, two caller edges, rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA",
        relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
