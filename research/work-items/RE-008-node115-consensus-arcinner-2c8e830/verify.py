#!/usr/bin/env python3
"""Run all static replay checks and prove this negative packet has no coverage credit."""
from hashlib import sha256
import json
import struct
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
START = 0x2C8E830
END = 0x2C8E8F7


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_overlap(row, comparison, pins):
    """Accept only a separate, complete match. This packet's three attempts stay negative."""
    def evidence(name):
        path = (ROOT / name).resolve()
        require(path.is_relative_to(ROOT) and not path.is_relative_to(HERE), "reused negative packet")
        data = path.read_bytes()
        require(sha256(data).hexdigest() == pins[name], "unverified evidence")
        return data

    require((row["target"], row["start"], row["end"]) == ("node115", START, END)
            and row.get("comparison_mode") is None, "unexpected coverage")
    require(row["target_body_sha256"] == comparison["target_body_sha256"], "different target")
    source = row["source"]
    start = source["offset"]
    require(source["encoding"] == "binary" and source["length"] == END-START and
            type(start) is int and start >= 0, "source extent")
    raw = evidence(source["path"])[start:start+END-START]
    require(len(raw) == END-START and sha256(raw).hexdigest() == source["body_sha256"] and
            all(source["body_sha256"] != x["raw_sha256"] for x in comparison["variants"]),
            "negative candidate or bad source")
    ref = row["relocations"]
    require(ref["path"] == row["evidence"], "relocation evidence")
    fields = json.loads(evidence(ref["path"]))
    for key in ref["pointer"]:
        fields = fields[key]
    linked = bytearray(raw)
    # The eight-option control already established the five operand sites.
    prior, = [x for x in comparison["variants"] if x["name"] == "eight"]
    for field, known in zip(fields, prior["fields"], strict=True):
        at = known["offset"]
        require((field["offset"], field["width"], field["kind"], field["addend"], field["destination"]) ==
                (at, 4, known["type"], -4, known["destination"]) and raw[at:at+4] == bytes(4),
                "different operand")
        struct.pack_into("<i", linked, at, known["destination"]-START-at-4)
    require(linked == (HERE / "target.bin").read_bytes(), "unmatched overlap")


def main():
    for script in ("target.py", "rebuild.py"):
        subprocess.run([sys.executable, "-B", str(HERE / script)], cwd=ROOT, check=True)
    comparison = json.loads((HERE / "comparison.json").read_text())
    require(comparison["exact_candidates"] == 0 and comparison["registered"] is False,
            "negative result changed")
    require(all(not row["exact"] and row["differences"] for row in comparison["variants"]),
            "unexpected exact candidate")
    paths = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
    overlaps = []
    for path in paths:
        for row in json.loads(path.read_text()).get("windows", []):
            if row["start"] < END and row["end"] > START:
                overlaps.append(row)
    require(len(overlaps) <= 1, "multiple overlapping registrations")
    if overlaps:
        pins = json.loads(paths[0].read_bytes())["evidence_sha256"]
        check_overlap(overlaps[0], comparison, pins)
    print("verified no coverage for any candidate in this packet")
    print("PASS: bounded negative evidence only; no reconstruction credit")


if __name__ == "__main__":
    main()
