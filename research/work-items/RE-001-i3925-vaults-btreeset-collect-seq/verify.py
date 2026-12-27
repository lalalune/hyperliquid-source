#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-btreeset-collect-seq (node 115, issue 3925).

rmp-serde 1.3.0 collect_seq for a BTreeSet<H160> (primitive-types 0.12.2) on an owned
Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> (config at +0x18). Dependency code: published-crate generics,
attributed to foundation / vendored-crates:rmp-serde, not vaults credit.
The harness adds one root-module user of UnknownLengthCompound::from for the same Serializer type (ser_unknown), so
that from is referenced from two CGUs, keeps hidden (not internal) linkage and is not ArgumentPromotion-ed; without it
the depth/config loads move above the malloc call (123 B of differences). See README.md and offline.log.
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
REL = "research/work-items/RE-001-i3925-vaults-btreeset-collect-seq"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

SIZE = 701
ID_PREFIX = "node115-i3925-vaults-btreeset-collect-seq-"
BIN_NAME = "hl_node115_vaults_btreeset_seq"
SYMBOL_PART = "11collect_seq17h"
CLAIMED = [0x2219B40, 0x2228BA0, 0x2236530, 0x527BFB0, 0x527EAF0, 0x52808C0]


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
    data = V.load_target()
    entry = [f for f in funcs if SYMBOL_PART in f[0] and len(f[1]) == SIZE
             and CLAIMED[0] in V.masked_hits(data, f[1], f[2])]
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


EXPECTED_CONTROL_PY_EXACT = ['#!/usr/bin/env python3', '"""Negative control for RE-001-i3925-vaults-btreeset-collect-seq.', '', 'Copies harness/ to a temporary directory, blanks the single line that calls ser_unknown() (line count unchanged, so', 'the function is dead and UnknownLengthCompound::from<Vec<u8>, StructMapConfig> has one CGU user only), rebuilds with', 'the same toolchain and reports the 701-B collect_seq against 0x2236530. Expected: relocation-unqualified, with the', 'depth/config loads above the malloc call (LLVM ArgumentPromotion of the internal from).', '"""', 'import shutil', 'import tempfile', 'import importlib.util', 'from pathlib import Path', '', 'HERE = Path(__file__).resolve().parent', '_spec = importlib.util.spec_from_file_location("i3925_btreeset_verify", HERE / "verify.py")', 'M = importlib.util.module_from_spec(_spec)', '_spec.loader.exec_module(M)', 'V = M.V', 'CALL = \'    println!("{}", ser_unknown().len());\'', '', '', 'def main():', '    data = V.load_target()', '    target = V.va_bytes(data, 0x2236530, M.SIZE)', '    with tempfile.TemporaryDirectory(prefix="i3925-btreeset-control-") as tmp:', '        shutil.copytree(HERE / "harness", Path(tmp) / "harness")', '        main_rs = Path(tmp) / "harness/src/main.rs"', '        lines = main_rs.read_text().split(chr(10))', '        assert lines.count(CALL) == 1', '        lines[lines.index(CALL)] = ""', '        main_rs.write_text(chr(10).join(lines))', '        V.HERE = Path(tmp)', '        V.BIN_NAME = M.BIN_NAME', '        V.SYMBOL_PART = M.SYMBOL_PART', '        V.EXPECTED = {M.SIZE}', '        funcs = V.rebuild()', '    print("control build: 701-B collect_seq instances:", len(funcs))', '    best = None', '    for sym, body, relocs in funcs:', '        plain = [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in relocs]', '        res = V.bp.compare(body, target, plain)', '        n = len(res["non_relocation_difference_offsets"])', '        print(" ", sym[-40:], "relocation_qualified", res["relocation_qualified"], "non-relocation differing bytes", n)', '        best = n if best is None else min(best, n)', '    assert best and best > 0, "control unexpectedly matches"', '    print("CONTROL: without the second from user no 701-B instance matches 0x2236530 (min", best, "differing bytes)")', '', '', 'if __name__ == "__main__":', '    main()']

def control_py_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CONTROL_PY_EXACT else 'control.py'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if control_py_exact_mismatch(open(_exact_dir / 'control.py').read().splitlines()):
        raise AssertionError('control.py exact mismatch')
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
                         "rel32_callers": [hex(c) if isinstance(c, int) else c for c in V.direct_callers(data, start)],
                         "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
                         "negative_controls": neg})
        (HERE / "bodies.bin").write_bytes(body)
        doc = {"packet": REL, "target_sha256": V.TARGET_SHA256, "records": recs,
               "masked_occurrences": [hex(h) for h in V.masked_hits(data, body, relocs)]}
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + chr(10))
    doc = json.loads((HERE / "records.json").read_text())
    cbody = (HERE / "bodies.bin").read_bytes()
    crel = doc["records"][0]["relocations"]
    if args.rebuild:
        assert cbody == body and crel == relocs and doc["records"][0]["symbol"] == sym, "rebuild differs"
    hits = V.masked_hits(data, cbody, crel)
    print("masked occurrences in .text:", [hex(h) for h in hits])
    assert [hex(h) for h in hits] == doc["masked_occurrences"], hits
    assert [r["start"] for r in doc["records"]] == CLAIMED
    claimed_dests = {}
    for rec in doc["records"]:
        for c in rec["callee_checks"]:
            claimed_dests.setdefault(c["symbol"], set()).add(c["destination"])
    for h in hits:
        if h in CLAIMED:
            continue
        res, dests, rod, neg = V.check(data, h, cbody, crel)
        calls = sorted({(r["symbol"][-40:], hex(d), fde_size(data, d)) for r, d in zip(crel, dests)
                        if r["kind"] == 4 and fde_size(data, d)})
        print("unclaimed masked occurrence", hex(h), "call destinations:", calls)
    total, rel_b = 0, 0
    for rec in doc["records"]:
        assert V.sha(cbody) == rec["body_sha256"] == rec["source_body_sha256"] and rec["relocations"] == crel
        res, dests, rod, neg = V.check(data, rec["start"], cbody, crel)
        assert [hex(d) for d in dests] == rec["target_relocation_destinations"]
        assert neg == rec["negative_controls"] and rod == rec["rodata_literals_equal"]
        for c in rec["callee_checks"]:
            assert fde_size(data, int(c["destination"], 16)) == c["target_fde_size"], c
        if args.rebuild:
            assert rec["callee_checks"] == callee_checks(data, relocs, dests, funcs), "callee checks differ"
        total += rec["size"]
        rel_b += res["relocation_bytes"]
        print(rec["start_va"], rec["size"], "B relocs", len(crel), "rodata literals equal", rod,
              "raw_equal", res["raw_equal"], "relocation_bytes", res["relocation_bytes"], "negative", neg)
        print("  callee checks (symbol, destination, rebuilt size, target FDE size, masked_equal):",
              [(c["symbol"][-48:], c["destination"], c["harness_size"], c["target_fde_size"], c["masked_equal"])
               for c in rec["callee_checks"]])
        if args.callers:
            print("  rel32 sites into", rec["start_va"], rec["rel32_callers"])
    groups = {}
    for rec in doc["records"]:
        groups.setdefault(tuple(rec["target_relocation_destinations"]), []).append(rec["start_va"])
    assert sorted(map(len, groups.values())) == [3, 3], groups
    for g in groups.values():
        print("twin group (all 13 relocation destinations equal):", g)
    if args.rebuild:
        print("rebuild reproduces committed body, relocations and callee checks")
    print("VERIFIED", REL + ":", len(doc["records"]), "FDEs relocation-qualified,", total, "B,",
          rel_b, "relocation bytes, 0 non-relocation differences")


if __name__ == "__main__":
    main()
