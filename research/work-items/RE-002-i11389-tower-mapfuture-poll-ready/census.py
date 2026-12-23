"""Adapter for tools/register_census_delta.py: tower 0.4.13 MapFuture::poll_ready instances 0x2e4c670 / 0x2e4c680."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SRC = REL + "/bodies.bin"
WINDOW_PREFIX = "node115-i11389-tower-mapfuture-poll-ready-"


def build_delta(records, bodies_sha, census_sha):
    windows = []
    for k, r in enumerate(records):
        assert r["raw_equal"]
        windows.append(dict(
            id=WINDOW_PREFIX + "%x" % r["start"], component="foundation", dependency="vendored-crates",
            label=r["label"], target="node115", start=r["start"], end=r["end"], target_body_sha256=r["body_sha256"],
            source=dict(path=SRC, encoding="binary", offset=0, length=3, body_sha256=r["body_sha256"]),
            source_kind=r["source_kind"],
            boundary_basis="Complete .eh_frame FDE equal to the rebuilt symbol size; reached through the BoxCloneService vtable poll_ready slot (+24)",
            evidence=REL + "/census.json",
            relocations=dict(path=REL + "/census.json", pointer=["records", k, "relocations"])))
    return dict(evidence_sha256={SRC: bodies_sha, REL + "/census.json": census_sha}, windows=windows)
