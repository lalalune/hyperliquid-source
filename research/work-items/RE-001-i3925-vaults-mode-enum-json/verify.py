#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-mode-enum-json (node 115, issue 3925).

serde_json Serialize of a three-variant unit enum whose variants are written as "e", "x", "d"
(tags 0, 1, 2); the vaults serializers 0x2bc6fd0, 0x44a3bd0 and 0x54a1170 call it for their "m" key.
This script reuses the helpers of the sibling packet RE-001-i3925-vaults-vault-rmp-serialize/verify.py.
Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild harness/ (rustc 1.95.0 ThinLTO) and require the same body and relocations.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import importlib.util
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-mode-enum-json"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

SIZE = 301
SYMBOL_PART = "hl_node115_vaults_mode_enum..M$GT$9serialize"
# Masked occurrences of the rebuilt body in .text. The same masked body also serves another enum whose
# literals are "e", "a", "d"; only the hits whose literals equal the rebuilt "x", "e", "d" are claimed.
MASKED_HITS = [0x27513E0, 0x2BC5AC0, 0x4207110, 0x44A2430, 0x4D72960, 0x54A0510]
CLAIMED = [0x2BC5AC0, 0x44A2430, 0x54A0510]
PARENTS = {0x2BC5AC0: 0x2BC6FD0, 0x44A2430: 0x44A3BD0, 0x54A0510: 0x54A1170}


def rebuild():
    V.HERE = HERE
    V.BIN_NAME = "hl_node115_vaults_mode_enum"
    V.SYMBOL_PART = SYMBOL_PART
    V.EXPECTED = {SIZE: CLAIMED}
    found = V.rebuild()
    assert len(found) == 1, len(found)
    return found[0]


def literal_check(data, start, relocs):
    """Per masked hit: do the .rodata relocations point at bytes equal to the rebuilt literals?"""
    target = V.va_bytes(data, start, SIZE)
    ok = True
    for r in relocs:
        if r["rodata_bytes"]:
            want = bytes.fromhex(r["rodata_bytes"])
            dest = start + r["offset"] + 4 + int.from_bytes(target[r["offset"]:r["offset"] + 4], "little", signed=True)
            ok &= V.va_bytes(data, dest, len(want)) == want
    return ok


def main():
    check_manifest()
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--callers", action="store_true", help="print rel32 call sites into each claimed window")
    args = ap.parse_args()
    data = V.load_target()
    if args.rebuild or args.write:
        rebuilt = rebuild()
        sym, body, relocs = rebuilt
        print("rebuilt", sym, len(body), "B, relocations", len(relocs))
    if args.write:
        recs = []
        for start in CLAIMED:
            res, dests, rod, neg = V.check(data, start, body, relocs)
            recs.append({"id": "node115-i3925-vaults-mode-enum-json-" + format(start, "x"),
                         "start": start, "end": start + SIZE, "start_va": hex(start), "size": SIZE,
                         "symbol": sym, "body_offset": 0, "body_sha256": V.sha(body), "source_offset": 0,
                         "source_body_sha256": V.sha(body),
                         "target_body_sha256": V.sha(V.va_bytes(data, start, SIZE)),
                         "relocations": relocs, "target_relocation_destinations": [hex(d) for d in dests],
                         "rodata_literals_equal": rod, "caller_window": hex(PARENTS[start]),
                         "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
                         "negative_controls": neg})
        (HERE / "bodies.bin").write_bytes(body)
        doc = {"packet": REL, "target_sha256": V.TARGET_SHA256, "records": recs}
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + chr(10))
    doc = json.loads((HERE / "records.json").read_text())
    body = (HERE / "bodies.bin").read_bytes()
    relocs = doc["records"][0]["relocations"]
    if args.rebuild:
        built = rebuilt
        assert body == built[1] and relocs == built[2] and doc["records"][0]["symbol"] == built[0], "rebuild differs"
    hits = V.masked_hits(data, body, relocs)
    print("masked occurrences in .text:", [hex(h) for h in hits])
    assert hits == MASKED_HITS, hits
    lit = {h: literal_check(data, h, relocs) for h in hits}
    print("rodata literals equal per masked occurrence:", {hex(h): v for h, v in lit.items()})
    assert [h for h in hits if lit[h]] == CLAIMED
    total, rel_b = 0, 0
    for rec in doc["records"]:
        assert V.sha(body) == rec["body_sha256"] == rec["source_body_sha256"] and rec["relocations"] == relocs
        if args.rebuild:
            assert rec["symbol"] == sym
        res, dests, rod, neg = V.check(data, rec["start"], body, rec["relocations"])
        assert [hex(d) for d in dests] == rec["target_relocation_destinations"]
        assert neg == rec["negative_controls"] and rod == rec["rodata_literals_equal"]
        total += rec["size"]
        rel_b += res["relocation_bytes"]
        print(rec["start_va"], rec["size"], "B relocs", len(relocs), "rodata literals equal", rod,
              "raw_equal", res["raw_equal"], "relocation_bytes", res["relocation_bytes"], "negative", neg)
        if args.callers:
            print("  rel32 sites into", rec["start_va"], V.direct_callers(data, rec["start"]),
                  "caller window", rec["caller_window"])
    if args.rebuild:
        print("rebuild reproduces committed body and relocations")
    print("VERIFIED", REL + ":", len(doc["records"]), "FDEs relocation-qualified,", total, "B,",
          rel_b, "relocation bytes, 0 non-relocation differences")


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == "__main__":
    main()
