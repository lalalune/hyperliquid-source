"""Two separate vote record FDEs. No helper or caller credit."""
from hashlib import sha256
from pathlib import Path

WINDOW_PREFIX = "node115-abci-live-record-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    body, evidence = D + "/bodies.bin", D + "/census.json"
    raw = Path(__file__).with_name("bodies.bin").read_bytes()
    if sha256(raw).hexdigest() != bodies_sha or len(raw) != 2520:
        raise ValueError("unexpected record objects")
    windows = []
    for row, va in zip(records, (0x27606d0, 0x2760bc0), strict=True):
        offset = len(windows)*1260
        part = raw[offset:offset+1260]
        if (row["start"], row["end"], row["source_offset"], len(row["relocations"])) != (
                va, va+1260, offset, 19) or row["source_body_sha256"] != sha256(part).hexdigest():
            raise ValueError("unexpected vote record")
        windows.append(dict(
            id=WINDOW_PREFIX+f"{va:x}", component="abci", target="node115",
            start=va, end=va+1260, target_body_sha256=row["target_body_sha256"],
            label=f"Live HashSignatureTracker record, event {part[0x297]} ({va:#x})",
            boundary_basis="Indexed #115 FDE with two tracker Locations and complete Rust STT_FUNC",
            source_kind="Independent Rust record path with opaque validation and insertion boundaries",
            source=dict(path=body, encoding="binary", offset=offset, length=1260,
                        body_sha256=row["source_body_sha256"]),
            evidence=evidence, relocations=dict(path=evidence, pointer=["records",len(windows),"relocations"])))
    return dict(windows=windows, evidence_sha256={body:bodies_sha, evidence:census_sha})
