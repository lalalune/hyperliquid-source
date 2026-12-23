"""Adapter for tools/register_census_delta.py: anyhow object_drop::<hyper::Error> at 0x16bf930."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-i11389-anyhow-hyper-objdrop-"


def build_delta(records, bodies_sha, census_sha):
    windows = []
    for k, r in enumerate(records):
        assert r["qualified"] and not r["already_registered"]
        windows.append(dict(
            id=WINDOW_PREFIX + "%x" % r["start"], component="foundation", dependency="vendored-crates",
            label="anyhow 1.0.86 anyhow::error::object_drop::<hyper::Error> (hyper 0.14.16 layout) (0x%x), object_drop slot of ErrorVTable 0x640a500" % r["start"],
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["offset"], length=r["length"], body_sha256=r["body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO probe, 16 codegen units: anyhow 1.0.86 (vendored), hyper 0.14.16, tikv-jemallocator 0.6.0 (Cargo.lock in probe/)",
            boundary_basis="Complete .eh_frame FDE equal to the rebuilt symbol size; relocation destinations resolved to the named callees",
            evidence=REL + "/census.json",
            relocations=dict(path=REL + "/census.json", pointer=["records", k, "relocations"])))
    return dict(evidence_sha256={REL + "/bodies.bin": bodies_sha, REL + "/census.json": census_sha}, windows=windows)
