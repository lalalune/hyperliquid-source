#!/usr/bin/env python3
"""RE-009 #3910 negative controls for match.py: a one-bit change at every non-relocation byte of each
recorded rebuilt body, and starts shifted by 16 bytes, must all be rejected. Static only."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import match as m  # noqa: E402


def main():
    node = m.target()
    rec = json.loads((HERE / "records.json").read_text())
    hexes = (HERE / "rebuilt.hex").read_text().split()
    failures = 0
    for row, h in zip(rec["records"], hexes):
        body = bytes.fromhex(h)
        m.check(node, row, body)
        rel = set()
        for f in row["relocations"]:
            rel.update(range(f["offset"], f["offset"] + 4))
        free = [i for i in range(len(body)) if i not in rel]
        rejected = 0
        for i in free:
            b = bytearray(body)
            b[i] ^= 1
            try:
                m.check(node, dict(row, source_body_sha256=m.sha(bytes(b))), bytes(b))
            except ValueError:
                rejected += 1
        failures += len(free) - rejected
        print(f"{row['start']:#x}: one-bit flip at each of {len(free)} non-relocation bytes rejected {rejected}/{len(free)}")
        for s in (row["start"] + 16, row["start"] - 16):
            try:
                m.check(node, dict(row, start=s), body)
                failures += 1
                print(f"shifted start {s:#x} ACCEPTED")
            except (ValueError, KeyError) as e:
                print(f"shifted start {s:#x} rejected ({type(e).__name__})")
    if failures:
        raise SystemExit(f"{failures} controls accepted")


if __name__ == "__main__":
    main()
