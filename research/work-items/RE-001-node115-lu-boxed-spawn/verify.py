#!/usr/bin/env python3
"""Offline checks for the lu.rs:215:36 boxed-spawn windows (no rebuild needed).

1. Every recorded relocation field of each target body resolves, and each probe
   symbol that is shared between instances resolves to one target address.
2. Re-run the repository comparison from bodies.bin against the target.
3. Negative controls: swapping instance bodies, and flipping one non-relocation
   byte in each body, must both fail relocation qualification.
"""
import hashlib, json, struct, sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '0x15d6230 0xa0 224 160 / 160 qualified []', '0x2a90f00 0xb0 224 160 / 160 qualified []', '0x2a911a0 0x280 224 160 / 160 qualified []', '0x2a90fe0 0x9a0 224 160 / 160 qualified []', '0x2a910c0 0x1ad0 224 160 / 160 qualified []', 'reproduced bodies.bin and comparison.json', 'records 5 bytes 1120 controls rejected 10']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


TEXT_DELTA = 0x1000  # .text VA 0x1419300 at file offset 0x1418300
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
doc = json.loads((HERE / "comparison.json").read_text())
blob = (HERE / "bodies.bin").read_bytes()

resolved = defaultdict(set)
bodies = []
for r in doc["records"]:
    tgt = data[r["start"] - TEXT_DELTA:r["end"] - TEXT_DELTA]
    src = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
    assert hashlib.sha256(tgt).hexdigest() == r["target_body_sha256"]
    assert hashlib.sha256(src).hexdigest() == r["source_body_sha256"]
    res = compare(src, tgt, r["relocations"])
    assert res["relocation_qualified"] and res["equal_non_relocation_bytes"] == res["non_relocation_bytes"] == 160
    for row in r["relocations"]:
        disp = struct.unpack_from("<i", tgt, row["offset"])[0]
        dest = r["start"] + row["offset"] + 4 + disp
        resolved[row["symbol"]].add(dest)
    bodies.append((r, src, tgt))

shared = dict()
for sym, dests in sorted(resolved.items()):
    used = sum(any(x["symbol"] == sym for x in r["relocations"]) for r in doc["records"])
    if used == len(doc["records"]) and len(dests) == 1:
        shared[sym] = hex(dests.pop())
print("shared references:", json.dumps(shared, indent=1))
need = ("0x64f03d8", "0x15d6730", "0x64df480", "0x64df508", "0x64df9f0", "0x64df4c0", "0x6401480")
assert all(a in shared.values() for a in need), need

fails = 0
for i, (r, src, tgt) in enumerate(bodies):
    other = bodies[(i + 1) % len(bodies)][1]
    fails += not compare(other, tgt, r["relocations"])["relocation_qualified"]
    masked = set(o for row in r["relocations"] for o in range(row["offset"], row["offset"] + 4))
    k = next(j for j in range(len(src)) if j not in masked and j > 0x30)
    bad = bytearray(src); bad[k] ^= 1
    fails += not compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"]
assert fails == 2 * len(bodies), fails
print("records", len(bodies), "bytes", sum(r["bytes"] for r, _, _ in bodies), "controls rejected", fails)
