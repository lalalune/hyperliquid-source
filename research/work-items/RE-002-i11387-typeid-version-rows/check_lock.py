"""Compare a Cargo.lock with every crate build that a TypeId of node #115 fixes, build dependencies included.

Prints one line per proven crate version that the lock does not have, then a summary. Offline, stdlib only.
"""
import sys
import tomllib
from pathlib import Path

import verify

lock = {}
for package in tomllib.loads(Path(sys.argv[1]).read_text())["package"]:
    lock.setdefault(package["name"], set()).add(package["version"])
want = sorted({tuple(line.split("\t")[1:3]) for line in verify.lines() if "@" not in line})   # no path packages
count = {"match": 0, "other version": 0, "missing": 0}
for crate, version in want:
    have = sorted(lock.get(crate, ()))
    verdict = "match" if version in have else "other version" if have else "missing"
    count[verdict] += 1
    if verdict != "match":
        print(verdict.upper(), crate, "node", version, "lock", ",".join(have) or "-")
print("SUMMARY", len(want), "proven crate versions:", ", ".join(f"{v} {k}" for k, v in count.items()))
