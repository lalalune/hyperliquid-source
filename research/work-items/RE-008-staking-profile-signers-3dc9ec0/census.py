"""Register only the inlined profile projection in the staking shard."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-profile-signers-3dc9ec0"
ROWS = 0x3dc9ec0


def build_delta(records, bodies_sha, census_sha):
    row, = records
    if not (row["start"] == ROWS and row["end"] == 0x3dca231 and row["source_body_sha256"] == bodies_sha
          and row["placed_sha256"] == row["target_sha256"] and len(row["relocations"]) == 8):
        raise ValueError("window")
    body, doc = [str((HERE/k).relative_to(ROOT)) for k in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=ROWS, end=row["end"],
                  label="Restore active signer projection from profile values (0x3dc9ec0)",
                  evidence=doc, target_body_sha256=row["target_sha256"],
                  source_kind="first-party clean-room Rust rebuild",
                  boundary_basis="Complete #115 FDE, rustc STT_FUNC, placed set caller, LSDA and CFI",
                  source=dict(path=body, encoding="binary", offset=0, length=881, body_sha256=bodies_sha),
                  relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, doc: census_sha})
