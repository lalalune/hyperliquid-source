"""Adapter for tools/register_census_delta.py: shell-wait drop_in_place::<wait_inner::{closure}> at 0x2ac30e0 / 0x2ca6960."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-i11389-shell-wait-inner-drop-"


def build_delta(records, bodies_sha, census_sha):
    windows = []
    seen = set()
    for k, r in enumerate(records):
        assert r["qualified"]
        if r["start"] in seen:
            raise ValueError(f"duplicate record start {r['start']:#x}")
        seen.add(r["start"])
        windows.append(dict(
            id=WINDOW_PREFIX + "%x" % r["start"], component="foundation",
            label="Shell wait (model) core::ptr::drop_in_place::<foundation_spawn_wrapper::wait_inner::{closure#0}> (0x%x), drop of the inner future of the shell-wait poll that calls it from %s" % (r["start"], ", ".join(r["callers"])),
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["offset"], length=r["length"], body_sha256=r["body_sha256"]),
            source_kind="first-party clean-room rebuild (RE-001-foundation-shell-wait-2c7fa40 model, Rust 1.95.0 ThinLTO, tokio 1.53.1, tikv-jemallocator), post-LTO object",
            boundary_basis="Complete .eh_frame FDE equal to the rebuilt symbol size; GOT relocation resolved to the registered _rjem_sdallocx window",
            evidence=REL + "/census.json",
            relocations=dict(path=REL + "/census.json", pointer=["records", k, "relocations"])))
    return dict(evidence_sha256={REL + "/bodies.bin": bodies_sha, REL + "/census.json": census_sha}, windows=windows)
