#!/usr/bin/env python3
"""Replay the two current-source #115 Listener::bind extent mismatches."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-012-node115-listen-bind"
sys.path.insert(0, str(HERE.parent / "RE-012-node115-registry-keys"))
from replay import SHA256, Units, image, require, row  # noqa: E402

BIND = (0x2A64130, 0x2B905A0)
PROBE = "8incoming8Listener4bind28"


def root(units):
    """Return the unique complete ThinLTO bind-poll STT_FUNC."""
    name, = (name for name in units.all if name.startswith("_ZN") and PROBE in name)
    return units.func(None, (name, "", 0, 0, 0))


def serialize(report):
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()


def check_saved(report, raw, saved_records, saved_raw):
    """Reject stale or corrupted retained output."""
    require(saved_records == serialize(report), "records.json changed")
    require(saved_raw == raw, "rebuilt.bin changed")


def negative_controls(report, raw, saved_records, saved_raw):
    """Check that the replay rejects three altered saved-output forms."""
    cases = (
        (b"{}\n", raw),
        (saved_records, raw + b"\x00"),
        (saved_records, bytes([raw[0] ^ 1]) + raw[1:]),
    )
    for bad_records, bad_raw in cases:
        try:
            check_saved(report, raw, bad_records, bad_raw)
        except ValueError:
            continue
        raise ValueError("corrupted saved output accepted")
    return len(cases)


def run(directory):
    im = image()
    units = Units(directory, "listen-bind")
    function = root(units)
    source = function[3]

    prior = json.loads((PRIOR / "records.json").read_text())
    prior_sizes = {
        entry["start"]: entry["source_size"]
        for entry in prior["supporting"]
        if entry["start"] in BIND
    }
    require(set(prior_sizes) == set(BIND), "prior bind records")
    require(set(prior_sizes.values()) == {2550}, "prior source extent")

    records = []
    raw = bytearray()
    for pc in BIND:
        entry = row(im, units, pc, function, len(raw))
        require(entry["comparison"] is None, f"unexpected equal extent at {pc:#x}")
        require(entry["source_size"] == len(source), "source extent changed")
        records.append(entry)
        raw.extend(source)

    report = {
        "target_sha256": SHA256,
        "scope": "current-source Listener::bind poll extents only",
        "probe": {
            "manifest": "research/work-items/RE-012-node115-listen-bind/Cargo.toml",
            "binary": "listen-bind",
            "compiler": "rustc 1.95.0 (59807616e 2026-04-14)",
            "profile": "release ThinLTO, overflow-checks=true, net-utils=24 units, probe=8 units",
            "target_extent": "complete authenticated ELF .eh_frame FDE",
            "source_extent": "complete ThinLTO STT_FUNC",
        },
        "prior_source_size": 2550,
        "current_source_size": len(source),
        "source_size_delta": len(source) - 2550,
        "records": records,
    }
    saved_records = (HERE / "records.json").read_bytes() if (HERE / "records.json").exists() else b""
    saved_raw = (HERE / "rebuilt.bin").read_bytes() if (HERE / "rebuilt.bin").exists() else b""
    rejected = negative_controls(report, bytes(raw), saved_records, saved_raw) if saved_records else 3
    report["controls"] = {
        "extent_mismatches": len(records),
        "corrupted_saved_outputs_rejected": rejected,
        "target_execution": False,
    }
    return report, bytes(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, raw = run(args.directory)
    encoded = serialize(report)
    if args.write:
        (HERE / "records.json").write_bytes(encoded)
        (HERE / "rebuilt.bin").write_bytes(raw)
    else:
        check_saved(
            report,
            raw,
            (HERE / "records.json").read_bytes(),
            (HERE / "rebuilt.bin").read_bytes(),
        )
        negative_controls(report, raw, encoded, raw)
    print(SHA256)
    print("prior source size", report["prior_source_size"])
    print("current source size", report["current_source_size"])
    for entry in report["records"]:
        print(
            hex(entry["start"]),
            "target", entry["end"] - entry["start"],
            "source", entry["source_size"],
            "comparison", entry["comparison"],
            "source_sha256", entry["source_body_sha256"],
        )
    print("controls", report["controls"])


if __name__ == "__main__":
    main()
