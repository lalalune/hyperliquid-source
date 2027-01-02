#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-vault-field-serializers (node 115, issue 3925).

The Vault SerializeStruct::serialize_field clones come from the harness of the sibling packet
RE-001-i3925-vaults-vault-rmp-serialize; this script reuses that packet verify.py helpers.
Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild the sibling harness and require the same bodies and relocations.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-vault-field-serializers"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

SYMBOL_PART = "SerializeStruct$GT$15serialize_field"
CLONES = [
    ("leader_commission-direct", 126, "leader_commission", [0x293D5D0]),
    ("lockup_duration-direct", 126, "lockup_duration", [0x2940AE0, 0x4E0DAB0]),
    ("relationship-direct", 798, "relationship", [0x293F740, 0x44F8060, 0x4E0CBF0]),
    ("s-direct", 139, "s", [0x293D110, 0x44FC0B0, 0x4E0D660]),
    ("leader_commission-vec", 400, "leader_commission", [0x293E6C0, 0x44FAF30, 0x4E0C400]),
    ("f64-vec-immediate-key", 391, "", [0x293D950, 0x44F9E90, 0x4E0B9B0]),
    ("relationship-vec", 1882, "childAddresses", [0x293C870, 0x44F5FB0, 0x4E0E590]),
    ("s-vec-immediate-key", 500, "", [0x2940DF0, 0x44FA3C0, 0x4E0E390]),
]


def first_literal(relocs):
    for r in relocs:
        if r["rodata_bytes"]:
            return bytes.fromhex(r["rodata_bytes"])
    return b""


def select(found):
    out = {}
    for name, size, lit, hits in CLONES:
        cands = []
        for f in found:
            first = first_literal(f[2])
            if len(f[1]) == size and first.startswith(lit.encode()) and (lit or not first):
                cands.append(f)
        if not (len(cands) == 1):
            raise AssertionError((name, len(cands)))
        out[name] = cands[0]
    return out


def rebuild():
    V.SYMBOL_PART = SYMBOL_PART
    V.EXPECTED = dict.fromkeys(size for _, size, _, _ in CLONES)
    return V.rebuild()


def write(data, bodies):
    blob, recs = b"", []
    for name, size, lit, hits in CLONES:
        sym, body, relocs = bodies[name]
        off = len(blob)
        blob += body
        for start in hits:
            res, dests, rod, neg = V.check(data, start, body, relocs)
            rid = "node115-i3925-vaults-vault-field-" + name + "-" + format(start, "x")
            recs.append({"id": rid, "clone": name,
                         "start": start, "end": start + size, "start_va": hex(start), "size": size,
                         "symbol": sym, "body_offset": off, "body_sha256": V.sha(body), "source_offset": off,
                         "source_body_sha256": V.sha(body),
                         "target_body_sha256": V.sha(V.va_bytes(data, start, size)),
                         "relocations": relocs, "target_relocation_destinations": [hex(d) for d in dests],
                         "rodata_literals_equal": rod,
                         "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
                         "negative_controls": neg})
    (HERE / "bodies.bin").write_bytes(blob)
    doc = {"packet": REL, "target_sha256": V.TARGET_SHA256, "records": recs}
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    data = V.load_target()
    if args.rebuild or args.write:
        bodies = select(rebuild())
        for name, size, lit, hits in CLONES:
            sym, body, relocs = bodies[name]
            got = V.masked_hits(data, body, relocs)
            print(" ", name, size, "B masked occurrences in .text:", [hex(h) for h in got])
            if not (got == hits):
                raise AssertionError(name)
    if args.write:
        write(data, bodies)
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "bodies.bin").read_bytes()
    expected = {name: hits for name, _, _, hits in CLONES}
    total, raw_eq, rel_b = 0, 0, 0
    for rec in doc["records"]:
        body = blob[rec["body_offset"]:rec["body_offset"] + rec["size"]]
        if not (V.sha(body) == rec["body_sha256"] == rec["source_body_sha256"]):
            raise AssertionError()
        if not (rec["start"] in expected[rec["clone"]]):
            raise AssertionError()
        if args.rebuild:
            same = body == bodies[rec["clone"]][1] and rec["relocations"] == bodies[rec["clone"]][2]
            if not (same):
                raise AssertionError("rebuild differs")
        if not (V.masked_hits(data, body, rec["relocations"]) == expected[rec["clone"]]):
            raise AssertionError()
        res, dests, rod, neg = V.check(data, rec["start"], body, rec["relocations"])
        if not ([hex(d) for d in dests] == rec["target_relocation_destinations"]):
            raise AssertionError()
        if not (neg == rec["negative_controls"] and rod == rec["rodata_literals_equal"]):
            raise AssertionError()
        total += rec["size"]
        raw_eq += res["raw_equal"]
        rel_b += res["relocation_bytes"]
        print(rec["start_va"], rec["size"], "B", rec["clone"], "relocs", len(rec["relocations"]),
              "rodata literals equal", rod, "raw_equal", res["raw_equal"], "negative", neg)
    if args.rebuild:
        print("rebuild reproduces committed bodies and relocations")
    print("VERIFIED", REL + ":", len(doc["records"]), "FDEs relocation-qualified,", total, "B,",
          raw_eq, "raw-equal,", rel_b, "relocation bytes, 0 non-relocation differences")


if __name__ == "__main__":
    main()
