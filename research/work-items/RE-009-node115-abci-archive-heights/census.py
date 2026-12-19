"""Restrict registration to the two unique archive closure instances."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-archive-heights-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    body, record = D + "/bodies.bin", D + "/census.json"
    windows = []
    offset = 0
    for i, (start, end, label) in enumerate([
        (0x37c0160, 0x37c033e, "Project selected checkpoint heights to decimal member names"),
        (0x38dddb0, 0x38ddfe6, "Test checkpoint height against periodic state names"),
    ]):
        r = records[i]
        if (r["start"], r["end"], r["hits"]) != (start, end, [start]):
            raise ValueError("unexpected extent or duplicate")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", component="abci", target="node115",
            start=start, end=end, target_body_sha256=r["target_body_sha256"],
            label=f"ABCI archive closure: {label} ({start:#x})",
            boundary_basis="Indexed #115 FDE and full Rust STT_FUNC, matching CFI and LSDA",
            source_kind="Independent Rust 1.95.0 archive closure in its iterator specialization",
            source=dict(path=body, encoding="binary", offset=offset, length=end-start,
                        body_sha256=r["source_body_sha256"]),
            evidence=record, relocations=dict(path=record, pointer=["models", i, "relocations"])))
        offset += end-start
    return dict(windows=windows, evidence_sha256={body:bodies_sha, record:census_sha})
