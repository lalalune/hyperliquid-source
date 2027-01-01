"""Four new library instances reached from ABCI records. No first-party credit."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import sha, register

WINDOW_PREFIX = "node115-record-drops-"
D = "research/work-items/RE-001-node115-record-drops/"
OWNERS = {"rust-core": "dep-rust-core-02", "rust-alloc": "dep-rust-alloc-02"}


# Compared here, but registered by RE-001 arc-byte-option: one window per extent.
ELSEWHERE = {0x457c3f0}


def build_delta(records, bodies_sha, census_sha):
    body, doc = D+'bodies.bin', D+'census.json'
    windows = []
    for i, (r, va) in enumerate(zip(records, (0x29ed6a0, 0x457c3f0, 0x56359d0, 0x5635bb0), strict=True)):
        hub = va == 0x457c3f0
        n = 121 if hub else 827 if va == 0x5635bb0 else 465
        if r['start'] != va or r['end'] != va+n or r['comparison']['relocation_qualified'] is not True:
            raise ValueError("record extent or comparison")
        label = "Arc::drop_slow over database hub" if hub else "drop_in_place of ABCI three-table record"
        if va == 0x5635bb0:
            label = "drop_in_place of fifteen-field ABCI EVM root"
        windows.append(dict(
            id=WINDOW_PREFIX+f"{va:x}", component="abci", target="node115",
            dependency="rust-alloc" if hub else "rust-core",
            start=va, end=va+n, target_body_sha256=r["target_body_sha256"],
            label=f"{label} ({va:#x}, layout stand-ins, external writer and database releases)",
            boundary_basis="Complete #115 FDE and STT_FUNC with corresponding CFI and LSDA",
            source_kind="Rust 1.95.0 sysroot monomorphization, ThinLTO, 16 CGUs",
            source=dict(path=body, encoding="binary", offset=r['source_offset'], length=n,
                        body_sha256=r["source_body_sha256"]),
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    windows = [w for w in windows if w['start'] not in ELSEWHERE]
    return dict(windows=windows, evidence_sha256={body:bodies_sha, doc:census_sha})
