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

doc = json.loads((HERE / "comparison.json").read_text())
blob = (HERE / "bodies.bin").read_bytes()
if not (doc["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
by_len = dict()
for r in doc["records"]:
    S = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
    T = text(r["start"], r["end"])
    if not (sha(S) == r["source_body_sha256"] and sha(T) == r["target_body_sha256"]):
        raise AssertionError()
    if not (sib_source(r["sibling_source"], r["source_length"]) == S):
        raise AssertionError()
    c = compare(S, T, r["relocations"])
    if not (c["relocation_qualified"] and c["bytes"] == r["bytes"]):
        raise AssertionError()
    if not (r["start"] >= 0x1419300 + 0x4fd7700 // 2):
        raise AssertionError("outside upper half")
    for site, fde, kind in r["code_edges"]:
        if not (edge_ok(site, kind, r["start"])):
            raise AssertionError()
    for slot in r["data_slots"]:
        if not (struct.unpack_from("<Q", BIN, slot - DATA_DELTA)[0] in (0, r["start"])):
            raise AssertionError()
    if not (r["code_edges"] or r["data_slots"]):
        raise AssertionError()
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
if not (fails == tried):
    raise AssertionError((fails, tried))
same = sum(a == b for r in doc["records"] for _, a, b in r["site_values"])
if not (all(a == b for r in doc["records"] for _, a, b in r["site_values"])):
    raise AssertionError("rule (h): masked site resolves elsewhere")
sites = sum(len(r["site_values"]) for r in doc["records"])
print("records", len(doc["records"]), "bytes", sum(r["bytes"] for r in doc["records"]),
      "raw_equal", sum(r["raw_equal"] for r in doc["records"]),
      "sites", sites, "same_resolved", same, "controls rejected", fails, "/", tried)
