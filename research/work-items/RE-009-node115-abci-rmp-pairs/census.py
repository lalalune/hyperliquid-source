"""Two first-party ABCI struct serializers, excluding their generic children."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-rmp-pairs-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    body = D + "/bodies.bin"
    record = D + "/census.json"
    windows = []
    expected = [(0x25d9000, 709, 0, "ntt"), (0x25d9350, 712, 709, "user_to_staking_link2")]
    for i, (row, spec) in enumerate(zip(records, expected, strict=True)):
        start, size, offset, key = spec
        if (row["start"], row["end"]-row["start"], row["source_offset"], row["key"]) != spec:
            raise ValueError("unexpected pair serializer")
        if len(row["relocations"]) != 7 or not row["comparison"]["relocation_qualified"]:
            raise ValueError("unqualified body")
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, "x"), component="abci", target="node115",
            start=start, end=start+size, target_body_sha256=row["target_body_sha256"],
            label=f"ABCI MessagePack {key} struct serializer ({start:#x})",
            boundary_basis="Complete #115 FDE, rustc STT_FUNC and equal CFI",
            source_kind="Rust 1.95.0 sequence-of-pairs layout probe",
            source=dict(path=body, encoding="binary", offset=offset, length=size,
                        body_sha256=row["source_body_sha256"]),
            evidence=record, relocations=dict(path=record, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={body:bodies_sha, record:census_sha})
