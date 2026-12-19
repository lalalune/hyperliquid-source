"""Only the four lower visitors. Exclude both upper twins and the shared drop."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-field-loops-"
D = "research/work-items/" + Path(__file__).resolve().parent.name
EXPECTED = [(0x2607240, 785, 10), (0x2a1ac50, 1057, 15),
            (0x37146b0, 1467, 22), (0x3715cd0, 795, 10)]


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
            label=f"ABCI root visitor over {count} singleton fields ({va:#x})",
            boundary_basis="Complete #115 FDE, Rust STT_FUNC and matching executable CFI program",
            source_kind="Rust 1.95.0 slot-first nested try_for_each over root fields",
            source=dict(path=body, encoding="binary", offset=offset, length=length,
                        body_sha256=r["source_body_sha256"]),
            evidence=record, relocations=dict(path=record, pointer=["records", i, "relocations"])))
        offset += length
    return dict(windows=windows, evidence_sha256={body: bodies_sha, record: census_sha})
