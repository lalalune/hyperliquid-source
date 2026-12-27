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
    assert len(entry) == 1, [(f[0], len(f[1])) for f in funcs if SYMBOL_PART in f[0]]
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


EXPECTED_OFFLINE_LOG_EXACT = ['Packet RE-001-i3925-vaults-json-u64-entry, offline log. Target artifacts/node/115/hl-node sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'overlaps.py is the box helper that lists overlapping node115 windows across research/byte-windows shards.', '', '$ python3 -B research/work-items/RE-001-i3925-vaults-json-u64-entry/verify.py --rebuild --callers', 'rebuilt _ZN10serde_core3ser12SerializeMap15serialize_entry17h7ae50f1db0f1c889E 396 B, relocations 9', "masked occurrences in .text: ['0x159b710', '0x159c8b0', '0x2ebf720']", "unclaimed masked occurrence 0x159c8b0 callee mismatches: [('0x1599120', 'FDE', 474, 'B vs rebuilt', 434, 'B')]", "0x159b710 396 B relocs 9 rodata literals equal 1 raw_equal False relocation_bytes 36 negative {'bit_flips_rejected': 360, 'bit_flip_sites': 360, 'reloc_shifts_rejected': 9, 'truncation_rejected': 1}", "  callees masked-equal to rebuilt bodies: [('nts17h2d3726f9d6a35834E.llvm.2422789844629748869', '0x159cbe0', 552), ('u6417h25e05015a2ad8d93E.llvm.2422789844629748869', '0x1599300', 434), ('serve21do_reserve_and_handle17hda5444242b06af7fE', '0x14cac50', 142)]", "  rel32 sites into 0x159b710 ['0x1545f25', '0x1548fbd', '0x1549019', '0x154933a', '0x1549368'] vaults caller windows []", "0x2ebf720 396 B relocs 9 rodata literals equal 1 raw_equal False relocation_bytes 36 negative {'bit_flips_rejected': 360, 'bit_flip_sites': 360, 'reloc_shifts_rejected': 9, 'truncation_rejected': 1}", "  callees masked-equal to rebuilt bodies: [('nts17h2d3726f9d6a35834E.llvm.2422789844629748869', '0x2ecabd0', 552), ('u6417h25e05015a2ad8d93E.llvm.2422789844629748869', '0x2eac1f0', 434), ('serve21do_reserve_and_handle17hda5444242b06af7fE', '0x2ef3770', 142)]", "  rel32 sites into 0x2ebf720 ['0x2ed6359', '0x2ed6383', '0x2ed63ac', '0x2ed647f', '0x2ed6eea', '0x2ed7c53', '0x2ed81be', '0x2ed833c', '0x2ed85ae', '0x2ed88a0', '0x2ed892a', '0x2f05d0c', '0x2f05d3a', '0x2f06e14', '0x2f12ece', '0x2f13325', '0x2f140c5', '0x2f144be', '0x2f158ad', '0x2f1713b', '0x2f17164', '0x2f18ce6', '0x2f19043', '0x2f19284'] vaults caller windows ['0x2ed7b10', '0x2ed8510']", 'rebuild reproduces committed body, relocations and callee checks', 'VERIFIED research/work-items/RE-001-i3925-vaults-json-u64-entry: 2 FDEs relocation-qualified, 792 B, 72 relocation bytes, 0 non-relocation differences', '', '$ python3 -B research/work-items/RE-001-i3925-vaults-json-u64-entry/register.py', '2 unclaimed of 2 records: 0 added, 2 replaced', '', '$ overlaps.py   (prints overlapping node115 windows; empty = none)', '', '== Harness shape exploration (session log excerpts, 2026-12-17; sizes from nm -S of the save-temps objects,', '== diffs from capstone-normalized instruction streams vs 0x2ebf720; not re-run by verify.py)', 'v1 8 structs String+3xu64, serde_json 1.0.154: serialize_entry 237/621 B; value u64 writer inlined.', 'v2 + to_vec of u64/Vec<u64>/Option/tuple/array: serialize_entry 223/237 B, key via out-of-line serialize_str (621 B).', 'v3 + collect_str users (Cs, Cs2): format_escaped_str_contents out of line (0x1e8), but serialize_key out of line (249 B);', '   serialize_entry<str,u64> 122 B.', 'v4 drop String fields (single serialize_entry instance): serialize_entry 345 B; do_reserve_and_handle called without', '   the elem_layout args (ecx=1, r8d=1 missing) and value call is u64::serialize(value, writer).', 'v5 + Vec::reserve on u64/u32/(u64,u16) vecs: serialize_entry 393 B, format_escaped_str_contents 552 B (= 0x2ecabd0),', '   serialize_u64 434 B (= 0x2eac1f0); value call still u64::serialize(value, writer).', 'v5b + struct Mix{usize, Su, u64, usize}: serialize_key out of line again (0x11a), serialize_entry 0x82/0x88 B. Rejected.', 'v6 v5 + to_vec(Vec<usize>), to_vec(Vec<Su>): serialize_entry 396 B, but 12 non-relocation bytes differ at offsets', '   31-35 and 64-70: mine loads writer=*ser before the state store (cmp [rdi+1],1 / mov r14,[r15] / je),', '   target branches first and reloads writer after mov byte [rdi+1],2.', '   - serde 1.0.229 + serde_json 1.0.140 (wave2 harness lock): same 12-byte difference.', '   - codegen-units = 1: serialize_entry inlined into SerializeStruct::serialize_field (340 B). Rejected.', '   - RUSTC_BOOTSTRAP=1 -Zmutable-noalias=no (diagnostic only): 111 vs 106 instructions. Rejected.', '   - codegen-units = 256: 396 B, masked hits 0x159b710 0x159c8b0 0x2ebf720 (this packet).']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
        assert cbody == body and crel == relocs and doc["records"][0]["symbol"] == sym, "rebuild differs"
    hits = V.masked_hits(data, cbody, crel)
    print("masked occurrences in .text:", [hex(h) for h in hits])
    assert hits == MASKED_HITS, hits
    assert [r["start"] for r in doc["records"]] == CLAIMED
    assert [u["start_va"] for u in doc["unclaimed_masked_hits"]] == [hex(h) for h in UNCLAIMED]
    for u in doc["unclaimed_masked_hits"]:
        res, dests, rod, neg = V.check(data, int(u["start_va"], 16), cbody, crel)
        assert [hex(d) for d in dests] == u["target_relocation_destinations"]
        bad = [c for c in u["callee_checks"] if not c["masked_equal"]]
        assert bad and all(fde_size(data, int(c["destination"], 16)) == c["target_fde_size"] != c["harness_size"]
                           for c in bad), u
        print("unclaimed masked occurrence", u["start_va"], "callee mismatches:",
              [(c["destination"], "FDE", c["target_fde_size"], "B vs rebuilt", c["harness_size"], "B") for c in bad])
    total, rel_b = 0, 0
    for rec in doc["records"]:
        assert V.sha(cbody) == rec["body_sha256"] == rec["source_body_sha256"] and rec["relocations"] == crel
        res, dests, rod, neg = V.check(data, rec["start"], cbody, crel)
        assert [hex(d) for d in dests] == rec["target_relocation_destinations"]
        assert neg == rec["negative_controls"] and rod == rec["rodata_literals_equal"]
        for c in rec["callee_checks"]:
            assert fde_size(data, int(c["destination"], 16)) == c["target_fde_size"] == c["harness_size"], c
            assert c["masked_equal"], c
        if args.rebuild:
            assert rec["callee_checks"] == callee_checks(data, relocs, dests, funcs), "callee checks differ"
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
