"""Adapter for tools/register_census_delta.py: anyhow 1.0.86 no_backtrace copy at 0x16d4500."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SRC = REL + "/bodies.bin"
WINDOW_PREFIX = "node115-i11389-anyhow-no-backtrace-"


def build_delta(records, bodies_sha, census_sha):
    windows = []
    for k, r in enumerate(records):
        assert r["raw_equal"]
        windows.append(dict(
            id=WINDOW_PREFIX + "%x" % r["start"], component="foundation", dependency="vendored-crates",
            label="anyhow 1.0.86 anyhow::error::no_backtrace (ThinLTO copy 0x%x), object_backtrace slot of %d anyhow ErrorVTables from 0x640a4a0" % (r["start"], len(r["tables"])),
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["body_sha256"],
            source=dict(path=SRC, encoding="binary", offset=0, length=3, body_sha256=r["body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO probe: anyhow 1.0.86 from vendored source (RE-009 rocksdb error probe), bodies.bin = its bodies.bin[242:245]",
            boundary_basis="Complete .eh_frame FDE equal to the rebuilt symbol size; reached through the ErrorVTable slot walk",
            evidence=REL + "/census.json",
            relocations=dict(path=REL + "/census.json", pointer=["records", k, "relocations"])))
    return dict(evidence_sha256={SRC: bodies_sha, REL + "/census.json": census_sha}, windows=windows)
