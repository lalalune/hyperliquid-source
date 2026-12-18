"""Single rust-alloc dependency window for the proposal tree builder."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-staking-proposal-bulk-"
START, CALLER = 0x1ce0aa0, 0x23b62a0


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row["start"] == START and row["end"] == START + 3182
    assert row["source_body_sha256"] == bodies_sha
    assert row["target_body_sha256"] == row["placed_sha256"]
    path = HERE.relative_to(ROOT).as_posix()
    code, ev = path + "/bodies.bin", path + "/census.json"
    window = dict(id=WINDOW_PREFIX + "1ce0aa0", target="node115", component="foundation",
                  dependency="rust-alloc", label="alloc BTreeMap bulk_push for 160-byte staking proposal rows",
                  start=START, end=row["end"], target_body_sha256=row["target_body_sha256"],
                  source=dict(path=code, encoding="binary", offset=0, length=3182, body_sha256=bodies_sha),
                  source_kind="sysroot-crate rebuild", evidence=ev,
                  boundary_basis="Full #115 FDE, proposal map reader via L1Map and from_iter, "
                                 "rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA",
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, ev: census_sha})
