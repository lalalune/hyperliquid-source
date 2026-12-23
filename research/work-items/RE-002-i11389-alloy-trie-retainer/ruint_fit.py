#!/usr/bin/env python3
"""Score every ruint release in the local cargo cache against the 32 z_vendor/ruint panic Location records of
node 115, with the rules of RE-002-node115-data-objects/versions.py (a position agrees when a token starts at
(line, column)). Extra source roots (unpacked .crate files) may be given as arguments. Reads only; nothing is
downloaded."""
import glob
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-data-objects"))
import scan  # noqa: E402
import versions  # noqa: E402

rows = versions.positions(scan.Node())["ruint"]
print("%d z_vendor/ruint positions" % len(rows))
roots = glob.glob(os.path.expanduser("~/.cargo/registry/src/*/ruint-[0-9]*")) + sys.argv[1:]
for root in sorted(roots, key=lambda r: [int(x) for x in Path(r).name[6:].split(".")]):
    print("%s %d/%d" % (Path(root).name, versions.score(root, rows, {}), len(rows)))
