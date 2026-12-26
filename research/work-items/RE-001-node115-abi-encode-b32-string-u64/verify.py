#!/usr/bin/env python3
"""Rebuild and verify RE-001-node115-abi-encode-b32-string-u64 (node 115, issue 3923).

0x44e67b0 (453 B) is ethers-core 2.0.14 `<([u8; 32], String, u64) as AbiEncode>::encode`, called once by the
unregistered function 0x36c8a10. Dependency code (published crate), registered as foundation /
vendored-crates:ethers-core, not abci credit. Helpers come from the sibling packet
RE-001-i3925-vaults-vault-rmp-serialize/verify.py.

Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild harness/ (cargo +1.95.0, ThinLTO) and require the same body and relocations; also compare
           rebuilt callees masked at their #115 destinations.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-node115-abi-encode-b32-string-u64"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402

START, SIZE = 0x44E67B0, 453
SYMBOL_PART = "ethers_core..abi..codec..AbiEncode$GT$6encode"
CALLER = 0x36C8A10  # unregistered; only direct caller (call at 0x36c8eef)



EXPECTED_RECORDS = {'packet': 'research/work-items/RE-001-node115-abi-encode-b32-string-u64', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'count': 1, 'rec': {'id': 'node115-abi-encode-b32-string-u64-44e67b0', 'start': 72247216, 'end': 72247669, 'start_va': '0x44e67b0', 'size': 453, 'symbol': '_ZN72_$LT$$LP$A$C$B$C$C$RP$$u20$as$u20$ethers_core..abi..codec..AbiEncode$GT$6encode17hd3c452c687081769E', 'body_offset': 0, 'body_sha256': 'b6b090d5ef88367f0b356f0e77a35d26badf96a46f0dde5bc32566826b5160e1', 'source_offset': 0, 'source_body_sha256': 'b6b090d5ef88367f0b356f0e77a35d26badf96a46f0dde5bc32566826b5160e1', 'target_body_sha256': 'a4461ddd82008580385c9f51cbc10e8ecd521e3666493a47df689b24c4df1ab4', 'comparison': {'bytes': 453, 'raw_equal_bytes': 397, 'relocation_bytes': 56, 'non_relocation_bytes': 397, 'equal_non_relocation_bytes': 397, 'raw_equal': False, 'relocation_qualified': True, 'non_relocation_difference_offsets': []}, 'negative_controls': {'bit_flips_rejected': 397, 'bit_flip_sites': 397, 'reloc_shifts_rejected': 14, 'truncation_rejected': 1}, 'masked_occurrences_in_text': ['0x44e67b0']}, 'relocations_sha256': '3d3d4c2e2b5464319cfe531fdd8b417b21ae1cbfefa91d9291904faa0bf4eebd', 'destinations': ['0x64df480', '0x64df480', '0x64e0140', '0x3d8fae0', '0x64df4a0', '0x64df490', '0x64df498', '0x44e3500', '0x64df4c0', '0x64df4a0', '0x3d8fae0', '0x64df4c0', '0x64df4a0', '0x63f0a50'], 'destination_table_sha256': '176e640b8d9d877839e52db35abc0401504a176fdefe9fba8b7160da9c49f32a'}


def records_summary(doc):
    rows = doc.get("records") or []
    if len(rows) != 1:
        return {"count": len(rows)}
    row = rows[0]
    return {"packet": doc.get("packet"), "target_sha256": doc.get("target_sha256"), "count": 1,
            "rec": {k: row.get(k) for k in ("id", "start", "end", "start_va", "size", "symbol",
                    "body_offset", "body_sha256", "source_offset", "source_body_sha256",
                    "target_body_sha256", "comparison", "negative_controls",
                    "masked_occurrences_in_text")},
            "relocations_sha256": hashlib.sha256(json.dumps(row.get("relocations"), sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "destinations": row.get("target_relocation_destinations"),
            "destination_table_sha256": hashlib.sha256(json.dumps(row.get("destination_table"), sort_keys=True, separators=(",", ":")).encode()).hexdigest()}


def records_mismatch(summary):
    return None if summary == EXPECTED_RECORDS else 'records.json'

def relative_relocs(data):
    """R_X86_64_RELATIVE rows of the dynamic relocation table: GOT slot -> addend."""
    shoff, = struct.unpack_from("<Q", data, 40)
    entsize, count, _ = struct.unpack_from("<HHH", data, 58)
    out = {}
    for i in range(count):
        sh = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize)
        if sh[1] == 4:
            for pos in range(sh[4], sh[4] + sh[5], 24):
                off, info, addend = struct.unpack_from("<QQq", data, pos)
                if info & 0xFFFFFFFF == 8:
                    out[off] = addend
    return out


def registered_starts():
    reg = {}
    for w in vreg.load()["windows"]:
        s = w["start"] if isinstance(w["start"], int) else int(w["start"], 16)
        reg[s] = "%s (%s/%s)" % (w["id"], w.get("component"), w.get("dependency"))
    return reg


def destination_table(data, relocs, dests):
    rel, reg = relative_relocs(data), registered_starts()
    table = []
    for r, d in zip(relocs, dests):
        row = {"offset": r["offset"], "symbol": r["symbol"], "destination": hex(d)}
        if r["kind"] == 9:  # GOTPCREL: the slot is a RELATIVE relocation or an import
            row["got_value"] = hex(rel[d]) if d in rel else "import"
            if d in rel:
                row["registered"] = reg.get(rel[d])
        else:
            row["registered"] = reg.get(d)
        table.append(row)
    return table


def rebuilt():
    V.HERE = HERE
    V.BIN_NAME = "hl_node115_b32_string_u64_abi"
    V.SYMBOL_PART = SYMBOL_PART
    V.EXPECTED = {SIZE: [START]}
    found = V.rebuild()
    assert len(found) == 1, [(s, len(b)) for s, b, r in found]
    return found[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    data = V.load_target()
    built = rebuilt() if (args.rebuild or args.write) else None
    if built:
        print("rebuilt", built[0], len(built[1]), "B,", len(built[2]), "relocations")
    if args.write:
        sym, body, relocs = built
        hits = V.masked_hits(data, body, relocs)
        assert hits == [START], [hex(h) for h in hits]
        res, dests, rod, neg = V.check(data, START, body, relocs)
        rec = {"id": "node115-abi-encode-b32-string-u64-%x" % START, "start": START, "end": START + SIZE,
               "start_va": hex(START), "size": SIZE, "symbol": sym, "body_offset": 0,
               "body_sha256": V.sha(body), "source_offset": 0, "source_body_sha256": V.sha(body),
               "target_body_sha256": V.sha(V.va_bytes(data, START, SIZE)), "relocations": relocs,
               "target_relocation_destinations": [hex(d) for d in dests],
               "destination_table": destination_table(data, relocs, dests),
               "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
               "negative_controls": neg, "masked_occurrences_in_text": [hex(h) for h in hits]}
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps({"packet": REL, "target_sha256": V.TARGET_SHA256,
                                                       "records": [rec]}, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text())
    assert records_mismatch(records_summary(doc)) is None, "records.json mismatch"
    blob = (HERE / "bodies.bin").read_bytes()
    for rec in doc["records"]:
        body = blob[rec["body_offset"]:rec["body_offset"] + rec["size"]]
        assert V.sha(body) == rec["body_sha256"] == rec["source_body_sha256"]
        if built:
            assert body == built[1] and rec["relocations"] == built[2], "rebuild differs from committed body"
        res, dests, rod, neg = V.check(data, rec["start"], body, rec["relocations"])
        assert [hex(d) for d in dests] == rec["target_relocation_destinations"]
        table = destination_table(data, rec["relocations"], dests)
        assert table == rec["destination_table"] and neg == rec["negative_controls"]
        hits = [hex(h) for h in V.masked_hits(data, body, rec["relocations"])]
        assert hits == rec["masked_occurrences_in_text"] == [hex(START)]
        print(rec["start_va"], rec["size"], "B", {k: res[k] for k in ("raw_equal_bytes", "relocation_bytes",
              "raw_equal", "relocation_qualified")}, "relocs", len(rec["relocations"]))
        print("   negative controls", neg)
        print("   masked occurrences in .text", hits)
        for t in table:
            print("   +0x%x %s -> %s %s %s" % (t["offset"], t["symbol"][-44:], t["destination"],
                                          t.get("got_value", ""), t.get("registered")))
        callers = V.direct_callers(data, rec["start"])
        print("   rel32 sites into", rec["start_va"], callers)
    print("VERIFIED", REL + ":", len(doc["records"]), "FDE relocation-qualified,", SIZE,
          "B, 0 non-relocation differences")


if __name__ == "__main__":
    main()
