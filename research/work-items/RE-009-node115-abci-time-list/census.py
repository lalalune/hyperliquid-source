"""Single time and nested list visitor. Exclude all helpers."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-time-list-"
D = "research/work-items/" + Path(__file__).resolve().parent.name
EXPECTED = [(0x262f520, 579, 2)]


def build_delta(records, bodies_sha, census_sha):
    windows = []
    body = D + "/bodies.bin"
    record = D + "/census.json"
    offset = 0
    for i, (r, (va, length, count)) in enumerate(zip(records, EXPECTED, strict=True)):
        if (r["start"], r["end"], r["source_offset"]) != (va, va+length, offset):
            raise ValueError("unexpected extent")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{va:x}", component="abci", target="node115",
            start=va, end=va+length, target_body_sha256=r["target_body_sha256"],
            label=f"ABCI root visitor over time and a nested list ({va:#x})",
            boundary_basis="Complete #115 FDE, Rust STT_FUNC and matching executable CFI program",
            source_kind="Rust 1.95.0 boxed buffered leaf and unary list visitor",
            source=dict(path=body, encoding="binary", offset=offset, length=length,
                        body_sha256=r["source_body_sha256"]),
            evidence=record, relocations=dict(path=record, pointer=["records", i, "relocations"])))
        offset += length
    return dict(windows=windows, evidence_sha256={body: bodies_sha, record: census_sha})
