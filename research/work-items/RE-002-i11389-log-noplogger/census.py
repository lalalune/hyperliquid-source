"""Adapter for tools/register_census_delta.py: byte windows for the three log 0.4.28 NopLogger methods."""
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = "node115-i11389-log-noplogger-fn-"
NAMES = {"7enabled": "enabled (returns false)", "3log": "log (empty)", "5flush": "flush (empty)"}


def build_delta(records, bodies_sha, census_sha):
    bodies = (HERE / "bodies.bin").read_bytes()
    windows = []
    for k, r in enumerate(records):
        key = [n for n in NAMES if "$GT$" + n + "17h" in r["symbol"]][0]
        body = bodies[r["offset"]:r["offset"] + r["length"]]
        assert hashlib.sha256(body).hexdigest() == r["body_sha256"] and r["raw_equal"]
        windows.append(dict(
            id=WINDOW_PREFIX + "%x" % r["start"], component="foundation", dependency="vendored-crates",
            label="log 0.4.28 <log::NopLogger as log::Log>::%s (0x%x), placed by its dyn Log vtable slot at 0x6494520" % (NAMES[key], r["start"]),
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["offset"], length=r["length"], body_sha256=r["body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO probe (log 0.4.28 from crates.io, Cargo.lock in probe/), post-LTO object",
            boundary_basis="Complete .eh_frame FDE equal to the rebuilt symbol size; reached through the NopLogger vtable referenced by log::LOGGER",
            evidence=REL + "/census.json",
            relocations=dict(path=REL + "/census.json", pointer=["records", k, "relocations"])))
    return dict(evidence_sha256={REL + "/bodies.bin": bodies_sha, REL + "/census.json": census_sha}, windows=windows)
