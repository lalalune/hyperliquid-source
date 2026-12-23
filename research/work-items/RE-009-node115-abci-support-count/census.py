"""Only the ABCI count predicate. Exclude other callers' copies."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-support-count-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    if (row["start"], row["end"], row["caller"], row["source_body_sha256"]) != (
            0x2738c80, 0x2738e7f, 0x28a9db0, bodies_sha):
        raise ValueError("unexpected support gate")
    body, evidence = D + "/bodies.bin", D + "/census.json"
    window = dict(id=WINDOW_PREFIX+"2738c80", component="abci", target="node115",
                  start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
                  label="Digest candidate support by count of eligible 20-byte keys",
                  boundary_basis="Complete indexed FDE and Rust STT_FUNC, direct call at 0x28a9f99",
                  source_kind="Independent Rust BTreeSet count with strict binary64 threshold",
                  source=dict(path=body, encoding="binary", offset=0, length=511,
                              body_sha256=bodies_sha),
                  evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body:bodies_sha, evidence:census_sha})
