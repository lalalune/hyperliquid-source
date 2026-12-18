"""A single shared L1Map reader. No aligned-byte or helper credit."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-validator-map-"


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    src, ev = path + "/bodies.bin", path + "/census.json"
    r, = records
    assert (r["start"], r["end"], r["source_length"]) == (0x2789b10, 0x2789fe2, 1218)
    assert bodies_sha == r["source_body_sha256"]
    window = dict(id=WINDOW_PREFIX + "2789b10", target="node115", component="foundation",
                  label="L1Map CValidator to ValidatorState MessagePack map visitor (0x2789b10)",
                  start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                  source=dict(path=src, encoding="binary", offset=0, length=r["source_length"],
                              body_sha256=bodies_sha),
                  source_kind="first-party clean-room rebuild", evidence=ev,
                  boundary_basis="Complete #115 FDE, two decoder routes and ThinLTO STT_FUNC",
                  comparison_mode="extent-mismatch")
    return dict(windows=[window], evidence_sha256={src: bodies_sha, ev: census_sha})
