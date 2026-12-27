#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-subaccount-abi-encode (node 115, issue 3925).

0x44e8140 (389 B) is ethers-core 2.0.14 `<(String, Address, u64, u64) as AbiEncode>::encode`, called by the
vaults window new_sub_account_user 0x366aca0. Dependency code (published crate), registered as foundation /
vendored-crates:ethers-core, not vaults credit. Helpers come from the sibling packet
RE-001-i3925-vaults-vault-rmp-serialize/verify.py.

Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild harness/ (cargo +1.95.0, ThinLTO) and require the same body and relocations; also compare
           rebuilt callees masked at their #115 destinations.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import importlib.util
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-subaccount-abi-encode"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402

START, SIZE = 0x44E8140, 389
SYMBOL_PART = "ethers_core..abi..codec..AbiEncode$GT$6encode"
CALLER = 0x366ACA0  # vaults new_sub_account_user (RE-007 batch 1)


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
    V.BIN_NAME = "hl_i3925_subacct_abi"
    V.SYMBOL_PART = SYMBOL_PART
    V.EXPECTED = {SIZE: [START]}
    found = V.rebuild()
    assert len(found) == 1, [(s, len(b)) for s, b, r in found]
    return found[0]


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ cargo +1.95.0 -V', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ grep -A2 -E "name = .(ethers-core|ethabi).$" research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/harness/Cargo.lock', 'name = "ethabi"', 'version = "18.0.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '--', 'name = "ethers-core"', 'version = "2.0.14"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '$ python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/verify.py --rebuild', 'rebuilt _ZN76_$LT$$LP$A$C$B$C$C$C$D$RP$$u20$as$u20$ethers_core..abi..codec..AbiEncode$GT$6encode17hd6134d5ae211ed7dE 389 B, 11 relocations', "0x44e8140 389 B {'raw_equal_bytes': 345, 'relocation_bytes': 44, 'raw_equal': False, 'relocation_qualified': True} relocs 11", "   negative controls {'bit_flips_rejected': 345, 'bit_flip_sites': 345, 'reloc_shifts_rejected': 11, 'truncation_rejected': 1}", "   masked occurrences in .text ['0x44e8140']", '   +0x1a _rjem_malloc -> 0x64df480 0x6355830 node115-native-w3-tls-0315 (foundation/native-libraries)', '   +0xcc ZN6ethabi7encoder6encode17h800f5dfc99d31cebE -> 0x64e0140 0x169e350 node115-action-wire-domain-169e350 (action-wire/vendored-crates)', '   +0xee hec8e8a600ddb64d7E.llvm.10854696693469897770 -> 0x3d8fae0  node115-action-wire-struct-3d8fae0 (action-wire/rust-core)', '   +0x103 _rjem_sdallocx -> 0x64df4a0 0x635de30 node115-native-w3-tls-0320 (foundation/native-libraries)', '   +0x124 lNYArtu3iFV_5alloc5alloc18handle_alloc_error -> 0x64df490 0x141e251 node115-reserve-failure-141e251 (foundation/rust-alloc)', '   +0x131 en..token..Token$GT$$GT$17hf4e39f1422c2542bE -> 0x44e3500  node115-w20-unattributed-b-44e3500 (foundation/rust-core)', '   +0x139 EmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x64df4c0 0x1680cab node115-std-1680cab (foundation/rust-core)', '   +0x14d hec8e8a600ddb64d7E.llvm.10854696693469897770 -> 0x3d8fae0  node115-action-wire-struct-3d8fae0 (action-wire/rust-core)', '   +0x162 EmfK2I1SDS_4core9panicking16panic_in_cleanup -> 0x64df4c0 0x1680cab node115-std-1680cab (foundation/rust-core)', '   +0x179 _rjem_sdallocx -> 0x64df4a0 0x635de30 node115-native-w3-tls-0320 (foundation/native-libraries)', '   +0x181 _Unwind_Resume -> 0x63f0a50  None', "   rel32 sites into 0x44e8140 ['0x366ade4']", 'VERIFIED research/work-items/RE-001-i3925-vaults-subaccount-abi-encode: 1 FDE relocation-qualified, 389 B, 0 non-relocation differences', '$ python3 tools/vaults_registry_i3925.py --overlaps', 'node115 window overlaps: 0', '$ python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/control.py', 'control alt shape: 389 B, masked occurrences in .text: []', 'CONTROL OK: same size, no masked match; the AbiEncode tuple shape is required']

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
        rec = {"id": "node115-i3925-vaults-subaccount-abi-encode-%x" % START, "start": START, "end": START + SIZE,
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
