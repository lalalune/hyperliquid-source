"""Two rust-core object bodies and five independently bound ABCI inventory sites."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-owned-iterator-drop-"
D = "research/work-items/" + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    body, evidence = D + "/bodies.bin", D + "/census.json"
    windows = []
    for row, va in zip(records, (0x2931280, 0x2931790, 0x2931d00, 0x53dab20, 0x53db030), strict=True):
        if (row["start"], row["end"], row["source_offset"], len(row["relocations"])) != (
                va, va+242, 0 if row["row_bytes"] == 80 else 242, 8):
            raise ValueError("unexpected drop")
        windows.append(dict(
            id=WINDOW_PREFIX+f"{va:x}", component="abci", dependency="rust-core", target="node115",
            start=va, end=row["end"], target_body_sha256=row["target_body_sha256"],
            label=f"rust-core drop of owning tree/deque iterator with {row['row_bytes']}-byte rows ({va:#x})",
            boundary_basis="Complete #115 FDE, rustc STT_FUNC, CFI and LSDA",
            source_kind="Rust 1.95.0 drop_in_place of owning iterator enum layout witness",
            source=dict(path=body, encoding="binary", offset=row["source_offset"], length=242,
                        body_sha256=row["source_body_sha256"]),
            evidence=evidence, relocations=dict(path=evidence, pointer=["records",len(windows),"relocations"])))
    return dict(windows=windows, evidence_sha256={body:bodies_sha, evidence:census_sha})
