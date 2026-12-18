"""RE-008 #3928. Keep the two alloc instantiations separate from the measured caller."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-staking-validator-union-"


def build_delta(records, bodies_sha, census_sha):
    body, doc = [f"research/work-items/{HERE.name}/{k}" for k in ("bodies.bin", "census.json")]
    plan = [(0x451d300, 395, 10, "BTreeSet from chained validator addresses"),
            (0x3dd08a0, 1219, 11, "Vec from cloned extra addresses and profile keys")]
    windows = []
    offset = 0
    for i, (row, (start, length, count, label)) in enumerate(zip(records, plan, strict=True)):
        if (row["start"] != start or row["end"] != start+length or row["source_offset"] != offset
                or row["target_sha256"] != row["placed_sha256"] or len(row["relocations"]) != count):
            raise ValueError("window")
        windows.append(dict(id=WINDOW_PREFIX+f"{start:x}", component="staking", dependency="rust-alloc",
                            target="node115", start=start, end=start+length, label=f"{label} ({start:#x})",
                            evidence=doc, target_body_sha256=row["target_sha256"],
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE, rustc STT_FUNC, caller chain, LSDA and CFI",
                            source=dict(path=body, encoding="binary", offset=offset, length=length,
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=doc, pointer=["records", i, "relocations"])))
        offset += length
    return dict(windows=windows, evidence_sha256={body: bodies_sha, doc: census_sha})
