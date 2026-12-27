#!/usr/bin/env python3
"""Offline checks for the upper-half masked-twin windows (no rebuild needed).

1. Recheck every target/source digest, relocation qualification, and every
   recorded code edge (decoded at its site) and data slot against node #115.
2. Each reused body equals its sibling window's pinned source excerpt.
3. Negative controls: flipping one non-relocation byte of each body, and
   comparing each twin with an unrelated body of equal length when one exists,
   must fail relocation qualification.
"""
import hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build  # noqa: E402
from build import compare, text, sha, sib_source, edge_ok, BIN, DATA_DELTA  # noqa: E402
import struct  # noqa: E402

EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse HEAD (selection base)', '3114d9143d997e706060bbcae078ab93163757eb', '$ python3 work/prsodd/clus.py   (clusters, bytes, unregistered upper-half twins sharing a masked key with a registered window)', '177 105423 478', '$ python3 work/prsodd/twins.py  (qualifying twins, bytes, non-qualifying)', "144 55501 Counter({'nq': 334})", '$ exclusions: twins (this list plus the evidence-relocation list) appearing as "start": N in other work-items', '115', '$ python3 work/prsodd/callers.py', '133 17 0', '$ python3 work/prsodd/mkpairs.py research/work-items/RE-001-node115-upper-twins-8  (records, component==sibling component)', '30 Counter({True: 21, False: 9})', '$ python3 build.py', 'records 30 bytes 10667 bodies 11 3278', '$ python3 verify.py', 'records 30 bytes 10667 raw_equal 0 sites 348 same_resolved 234 controls rejected 30 / 30']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


doc = json.loads((HERE / "comparison.json").read_text())
blob = (HERE / "bodies.bin").read_bytes()
assert doc["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
by_len = dict()
for r in doc["records"]:
    S = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
    T = text(r["start"], r["end"])
    assert sha(S) == r["source_body_sha256"] and sha(T) == r["target_body_sha256"]
    assert sib_source(r["sibling_source"], r["source_length"]) == S
    c = compare(S, T, r["relocations"])
    assert c["relocation_qualified"] and c["bytes"] == r["bytes"]
    assert r["start"] >= 0x1419300 + 0x4fd7700 // 2, "outside upper half"
    for site, fde, kind in r["code_edges"]:
        assert edge_ok(site, kind, r["start"])
    for slot in r["data_slots"]:
        assert struct.unpack_from("<Q", BIN, slot - DATA_DELTA)[0] in (0, r["start"])
    assert r["code_edges"] or r["data_slots"]
    by_len.setdefault(r["source_length"], []).append((r, S, T))
fails = tried = 0
for group in by_len.values():
    for i, (r, S, T) in enumerate(group):
        masked = set(o + k for row in r["relocations"] for o in [row["offset"]] for k in range(4))
        j = next(k for k in range(len(S)) if k not in masked)
        bad = bytearray(S); bad[j] ^= 0xff
        tried += 1; fails += not compare(bytes(bad), T, r["relocations"])["relocation_qualified"]
        other = next((x for x in group if x[1] != S), None)
        if other:
            tried += 1; fails += not compare(other[1], T, r["relocations"])["relocation_qualified"]
assert fails == tried, (fails, tried)
same = sum(a == b for r in doc["records"] for _, a, b in r["site_values"])
sites = sum(len(r["site_values"]) for r in doc["records"])
print("records", len(doc["records"]), "bytes", sum(r["bytes"] for r in doc["records"]),
      "raw_equal", sum(r["raw_equal"] for r in doc["records"]),
      "sites", sites, "same_resolved", same, "controls rejected", fails, "/", tried)
