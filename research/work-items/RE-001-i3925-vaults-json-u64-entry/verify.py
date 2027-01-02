#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-json-u64-entry (node 115, issue 3925).

serde_json SerializeMap::serialize_entry<str, u64> (compact formatter, Vec<u8> writer). The registered
vaults serializers 0x2ed7b10 and 0x2ed8510 call the copy at 0x2ebf720; 22 further rel32 call sites in other
components reach it too, and two foundation-called copies sit at 0x159b710 and 0x159c8b0.
This script reuses the helpers of the sibling packet RE-001-i3925-vaults-vault-rmp-serialize/verify.py.
Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild harness/ (rustc 1.95.0 ThinLTO) and require the same body, relocations and callee checks.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-json-u64-entry"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

SIZE = 396
ID_PREFIX = "node115-i3925-vaults-json-u64-entry-"
BIN_NAME = "hl_node115_vaults_json_u64_entry"
SYMBOL_PART = "SerializeMap15serialize_entry"
MASKED_HITS = [0x159B710, 0x159C8B0, 0x2EBF720]
UNCLAIMED_NOTE = ("0x159c8b0 is masked-equal too, but its value call reaches the 474-B FDE 0x1599120 (an i64 writer: "
                  "neg/cmovs), not a body equal to the rebuilt 434-B u64 writer, so it is another instantiation; not claimed")
CLAIMED = [0x159B710, 0x2EBF720]
UNCLAIMED = [0x159C8B0]
VAULTS_CALLERS = {0x2EBF720: ["0x2ed7b10", "0x2ed8510"]}


class _All:
    def __contains__(self, item):
        return True


def rebuild():
    """Return (entry, all_functions) from a fresh harness build."""
    V.HERE = HERE
    V.BIN_NAME = BIN_NAME
    V.SYMBOL_PART = ""
    V.EXPECTED = _All()
    funcs = V.rebuild()
    entry = [f for f in funcs if SYMBOL_PART in f[0] and len(f[1]) == SIZE]
    if not (len(entry) == 1):
        raise AssertionError([(f[0], len(f[1])) for f in funcs if SYMBOL_PART in f[0]])
    return entry[0], funcs


def fde_size(data, va):
    rec = [r for r in V.fde_extents(data)[1] if r["start"] == va]
    return rec[0]["end"] - rec[0]["start"] if rec else None


def callee_checks(data, relocs, dests, funcs):
    """For each relocation naming a harness function: is that rebuilt body masked-equal at the destination?"""
    by_name = {}
    for sym, body, rel in funcs:
        by_name.setdefault(sym, (body, rel))
    out = []
    seen = set()
    for r, d in zip(relocs, dests):
        name = r["symbol"][len(".text."):] if r["symbol"].startswith(".text.") else r["symbol"]
        if name not in by_name or (name, d) in seen:
            continue
        seen.add((name, d))
        body, rel = by_name[name]
        out.append({"symbol": name, "destination": hex(d), "harness_size": len(body),
                    "target_fde_size": fde_size(data, d),
                    "masked_equal": d in V.masked_hits(data, body, rel)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--callers", action="store_true", help="print rel32 call sites into each claimed window")
    args = ap.parse_args()
    data = V.load_target()
    if args.rebuild or args.write:
        (sym, body, relocs), funcs = rebuild()
        print("rebuilt", sym, len(body), "B, relocations", len(relocs))
    if args.write:
        recs = []
        for start in CLAIMED:
            res, dests, rod, neg = V.check(data, start, body, relocs)
            recs.append({"id": ID_PREFIX + format(start, "x"),
                         "start": start, "end": start + SIZE, "start_va": hex(start), "size": SIZE,
                         "symbol": sym, "body_offset": 0, "body_sha256": V.sha(body), "source_offset": 0,
                         "source_body_sha256": V.sha(body),
                         "target_body_sha256": V.sha(V.va_bytes(data, start, SIZE)),
                         "relocations": relocs, "target_relocation_destinations": [hex(d) for d in dests],
                         "rodata_literals_equal": rod,
                         "callee_checks": callee_checks(data, relocs, dests, funcs),
                         "vaults_caller_windows": VAULTS_CALLERS.get(start, []),
                         "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
                         "negative_controls": neg})
        unclaimed = []
        for start in UNCLAIMED:
            res, dests, rod, neg = V.check(data, start, body, relocs)
            unclaimed.append({"start_va": hex(start), "size": SIZE,
                              "target_relocation_destinations": [hex(d) for d in dests],
                              "callee_checks": callee_checks(data, relocs, dests, funcs),
                              "reason": UNCLAIMED_NOTE})
        (HERE / "bodies.bin").write_bytes(body)
        doc = {"packet": REL, "target_sha256": V.TARGET_SHA256, "records": recs, "unclaimed_masked_hits": unclaimed}
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + chr(10))
    doc = json.loads((HERE / "records.json").read_text())
    cbody = (HERE / "bodies.bin").read_bytes()
    crel = doc["records"][0]["relocations"]
    if args.rebuild:
        if not (cbody == body and crel == relocs and doc["records"][0]["symbol"] == sym):
            raise AssertionError("rebuild differs")
    hits = V.masked_hits(data, cbody, crel)
    print("masked occurrences in .text:", [hex(h) for h in hits])
    if not (hits == MASKED_HITS):
        raise AssertionError(hits)
    if not ([r["start"] for r in doc["records"]] == CLAIMED):
        raise AssertionError()
    if not ([u["start_va"] for u in doc["unclaimed_masked_hits"]] == [hex(h) for h in UNCLAIMED]):
        raise AssertionError()
    for u in doc["unclaimed_masked_hits"]:
        res, dests, rod, neg = V.check(data, int(u["start_va"], 16), cbody, crel)
        if not ([hex(d) for d in dests] == u["target_relocation_destinations"]):
            raise AssertionError()
        bad = [c for c in u["callee_checks"] if not c["masked_equal"]]
        if not (bad and all(fde_size(data, int(c["destination"], 16)) == c["target_fde_size"] != c["harness_size"]
                           for c in bad)):
            raise AssertionError(u)
        print("unclaimed masked occurrence", u["start_va"], "callee mismatches:",
              [(c["destination"], "FDE", c["target_fde_size"], "B vs rebuilt", c["harness_size"], "B") for c in bad])
    total, rel_b = 0, 0
    for rec in doc["records"]:
        if not (V.sha(cbody) == rec["body_sha256"] == rec["source_body_sha256"] and rec["relocations"] == crel):
            raise AssertionError()
        res, dests, rod, neg = V.check(data, rec["start"], cbody, crel)
        if not ([hex(d) for d in dests] == rec["target_relocation_destinations"]):
            raise AssertionError()
        if not (neg == rec["negative_controls"] and rod == rec["rodata_literals_equal"]):
            raise AssertionError()
        for c in rec["callee_checks"]:
            if not (fde_size(data, int(c["destination"], 16)) == c["target_fde_size"] == c["harness_size"]):
                raise AssertionError(c)
            if not (c["masked_equal"]):
                raise AssertionError(c)
        if args.rebuild:
            if not (rec["callee_checks"] == callee_checks(data, relocs, dests, funcs)):
                raise AssertionError("callee checks differ")
        total += rec["size"]
        rel_b += res["relocation_bytes"]
        print(rec["start_va"], rec["size"], "B relocs", len(crel), "rodata literals equal", rod,
              "raw_equal", res["raw_equal"], "relocation_bytes", res["relocation_bytes"], "negative", neg)
        print("  callees masked-equal to rebuilt bodies:",
              [(c["symbol"][-48:], c["destination"], c["harness_size"]) for c in rec["callee_checks"]])
        if args.callers:
            print("  rel32 sites into", rec["start_va"], V.direct_callers(data, rec["start"]),
                  "vaults caller windows", rec["vaults_caller_windows"])
    if args.rebuild:
        print("rebuild reproduces committed body, relocations and callee checks")
    print("VERIFIED", REL + ":", len(doc["records"]), "FDEs relocation-qualified,", total, "B,",
          rel_b, "relocation bytes, 0 non-relocation differences")


if __name__ == "__main__":
    main()
