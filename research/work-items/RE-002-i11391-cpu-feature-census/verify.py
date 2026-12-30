#!/usr/bin/env python3
"""Replay every claim of this packet from the pinned node #115 ELF.

Runs, from any directory:
  census.py            whole-binary non-baseline instruction census and dispatch check
  census.py --control  planted POPCNT in a non-dispatched function must be reported
  cpu_pair.py          target-cpu pair builds of the #115-matched zmij::to_decimal pair
and checks the packet manifest. Static only: nothing from the target is executed.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    for args in (["census.py"], ["census.py", "--control"], ["cpu_pair.py"]):
        result = subprocess.run([sys.executable, "-B", str(HERE / args[0]), *args[1:]], cwd=HERE)
        if result.returncode:
            print("FAILED:", " ".join(args))
            return 1
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'census.json', 'census.py', 'cpu-pair.json', 'cpu_pair.py', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() != digest:
            print("MANIFEST mismatch:", name)
            return 1
    print("verify OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
