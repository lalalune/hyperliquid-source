#!/usr/bin/env python3
"""Run all static replay checks and prove this negative packet has no coverage credit."""
import json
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
                overlaps.append((path.name, row["id"], row["start"], row["end"]))
    require(not overlaps, f"selected FDE is registered: {overlaps}")
    print("verified no registered byte window overlaps 0x2c8e830..0x2c8e8f7")
    print("PASS: bounded negative evidence only; no reconstruction credit")


if __name__ == "__main__":
    main()
