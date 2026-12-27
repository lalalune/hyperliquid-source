#!/usr/bin/env python3
"""Supersede the two non-relocation-qualified alloy-primitives HSE2 rows in place, preserving prior_candidate."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest  # noqa: E402
from vaults_registry_i3925 import load, overlaps, replace_windows  # noqa: E402

PACKET_REL = Path(__file__).resolve().parent.relative_to(ROOT)
RECORD_REL = str(PACKET_REL / "records.json")
BODIES_REL = str(PACKET_REL / "bodies.bin")

PINS = {
    RECORD_REL: digest((ROOT / RECORD_REL).read_bytes()),
    BODIES_REL: digest((ROOT / BODIES_REL).read_bytes()),
}
DOC = json.loads((ROOT / RECORD_REL).read_bytes())
BLOB = (ROOT / BODIES_REL).read_bytes()
REG = load()

assert REG["targets"]["node115"]["sha256"] == DOC["target_sha256"]
EXPECTED_STARTS = [0x298D2F0, 0x298E150]
assert [r["start"] for r in DOC["records"]] == EXPECTED_STARTS

ROWS = []
for i, r in enumerate(DOC["records"]):
    a, end = r["start"], r["end"]
    (current,) = [w for w in REG["windows"] if w["target"] == "node115" and w["start"] < end and a < w["end"]]
    old = current.get("prior_candidate", current)
    assert old["id"] == f"node115-i3929-hse2-{a:x}"
    assert old["component"] == "foundation" and old["dependency"] == "vendored-crates"
    assert old["evidence"].endswith("/RE-002-i3929-harness-same-extent-wave2/census.json")
    assert (old["start"], old["end"], old["target_body_sha256"]) == (a, end, r["target_body_sha256"])
    pos = r["source_offset"]
    assert digest(BLOB[pos : pos + end - a]) == r["source_body_sha256"]
    assert r["relocation_qualified"] and not r["prior"]["relocation_qualified"]
    assert r["cfi_equal"] and r["lsda_equal"]
    row = dict(
        old,
        source=dict(
            path=BODIES_REL,
            encoding="binary",
            offset=pos,
            length=end - a,
            body_sha256=r["source_body_sha256"],
        ),
        evidence=RECORD_REL,
        label=r["label"],
        boundary_basis="Full FDE, byte-identical .eh_frame CFI and .gcc_except_table LSDA, verified caller edges, all 39 relocations resolved, and full ThinLTO STT_FUNC.",
        prior_candidate=old,
        relocations=dict(path=RECORD_REL, pointer=["records", i, "relocations"]),
    )
    assert current in (old, row)
    ROWS.append(row)

if sys.argv[1:] == ["--apply"]:
    assert str(PACKET_REL) == "research/work-items/RE-011-i3922-alloy-bits-ser-298d2f0"
    replace_windows(ROWS, evidence=PINS)
    assert overlaps() == [], "overlaps detected after replacement"
    print("Applied 2 replacements:", [hex(a) for a in EXPECTED_STARTS])
elif sys.argv[1:] == ["--dry-run"]:
    print("Validated 2 replacements (dry-run):", [hex(a) for a in EXPECTED_STARTS])
else:
    assert not sys.argv[1:], f"unexpected args: {sys.argv[1:]}"
    assert all(REG["evidence_sha256"].get(k) == v for k, v in PINS.items()), "evidence_sha256 pins missing or stale"
    assert all(row in REG["windows"] for row in ROWS), "replaced rows not present in registry"
    assert overlaps() == [], "overlaps detected in registry"
    print("Verified 2 superseded windows:", [hex(a) for a in EXPECTED_STARTS])
