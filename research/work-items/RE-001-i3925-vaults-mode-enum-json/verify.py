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
import json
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


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ python3 research/work-items/RE-001-i3925-vaults-mode-enum-json/verify.py --rebuild --callers', 'rebuilt _ZN27hl_node115_vaults_mode_enum1_87_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$hl_node115_vaults_mode_enum..M$GT$9serialize17h13f92db9d14c0d93E 301 B, relocations 8', "masked occurrences in .text: ['0x27513e0', '0x2bc5ac0', '0x4207110', '0x44a2430', '0x4d72960', '0x54a0510']", "rodata literals equal per masked occurrence: {'0x27513e0': False, '0x2bc5ac0': True, '0x4207110': False, '0x44a2430': True, '0x4d72960': False, '0x54a0510': True}", "0x2bc5ac0 301 B relocs 8 rodata literals equal 3 raw_equal False relocation_bytes 32 negative {'bit_flips_rejected': 269, 'bit_flip_sites': 269, 'reloc_shifts_rejected': 8, 'truncation_rejected': 1}", "  rel32 sites into 0x2bc5ac0 ['0x25b5fe2', '0x2bc7074'] caller window 0x2bc6fd0", "0x44a2430 301 B relocs 8 rodata literals equal 3 raw_equal False relocation_bytes 32 negative {'bit_flips_rejected': 269, 'bit_flip_sites': 269, 'reloc_shifts_rejected': 8, 'truncation_rejected': 1}", "  rel32 sites into 0x44a2430 ['0x44a3c74', '0x4732453'] caller window 0x44a3bd0", "0x54a0510 301 B relocs 8 rodata literals equal 3 raw_equal False relocation_bytes 32 negative {'bit_flips_rejected': 269, 'bit_flip_sites': 269, 'reloc_shifts_rejected': 8, 'truncation_rejected': 1}", "  rel32 sites into 0x54a0510 ['0x507c4c2', '0x54a1214'] caller window 0x54a1170", 'rebuild reproduces committed body and relocations', 'VERIFIED research/work-items/RE-001-i3925-vaults-mode-enum-json: 3 FDEs relocation-qualified, 903 B, 96 relocation bytes, 0 non-relocation differences', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x2bc5ac0 --stop-address=$((0x2bc5ac0+0x7f)) artifacts/node/115/hl-node | grep -E "cmp +eax|lea +rsi"', ' 2bc5ac8:\tcmp    eax,0x1', ' 2bc5aec:\tlea    rsi,[rip+0xfffffffffda46e8f]        # 60c982 ', ' 2bc5b14:\tlea    rsi,[rip+0xfffffffffda46e66]        # 60c981 ', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x44a2430 --stop-address=$((0x44a2430+0x7f)) artifacts/node/115/hl-node | grep -E "cmp +eax|lea +rsi"', ' 44a2438:\tcmp    eax,0x1', ' 44a245c:\tlea    rsi,[rip+0xfffffffffc32ea3d]        # 7d0ea0 ', ' 44a2484:\tlea    rsi,[rip+0xfffffffffc32e74e]        # 7d0bd9 ', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x54a0510 --stop-address=$((0x54a0510+0x7f)) artifacts/node/115/hl-node | grep -E "cmp +eax|lea +rsi"', ' 54a0518:\tcmp    eax,0x1', ' 54a053c:\tlea    rsi,[rip+0xfffffffffb488b19]        # 92905c ', ' 54a0564:\tlea    rsi,[rip+0xfffffffffb488a0c]        # 928f77 ', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x27513e0 --stop-address=$((0x27513e0+0x7f)) artifacts/node/115/hl-node | grep -E "cmp +eax|lea +rsi"', ' 27513e8:\tcmp    eax,0x1', ' 275140c:\tlea    rsi,[rip+0xfffffffffdea5880]        # 5f6c93 ', ' 2751434:\tlea    rsi,[rip+0xfffffffffdea528a]        # 5f66c5 ', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x4207110 --stop-address=$((0x4207110+0x7f)) artifacts/node/115/hl-node | grep -E "cmp +eax|lea +rsi"', ' 4207118:\tcmp    eax,0x1', ' 420713c:\tlea    rsi,[rip+0xfffffffffc5c12f0]        # 7c8433 ', ' 4207164:\tlea    rsi,[rip+0xfffffffffc5c1605]        # 7c8770 ', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x4d72960 --stop-address=$((0x4d72960+0x7f)) artifacts/node/115/hl-node | grep -E "cmp +eax|lea +rsi"', ' 4d72968:\tcmp    eax,0x1', ' 4d7298c:\tlea    rsi,[rip+0xfffffffffbba3d25]        # 9166b8 ', ' 4d729b4:\tlea    rsi,[rip+0xfffffffffbba3de4]        # 91679f ', '$ python3 -c (read the six one-byte literals of 0x44a2430 and 0x27513e0)', "0x7d0ea0 b'x'", "0x7d0bd9 b'e'", "0x7d0ea1 b'd'", "0x5f6c93 b'a'", "0x5f66c5 b'e'", "0x5f679b b'd'", '$ objdump caller keys of 0x44a3bd0 (lea rsi / mov edx / call)', ' 44a3c21:\tlea    rsi,[rip+0xfffffffffc32cfe8]        # 7d0c10 ', ' 44a3c2b:\tmov    edx,0x1', ' 44a3c30:\tcall   4713ba0 ', ' 44a3c74:\tcall   44a2430 ', ' 44a3c87:\tlea    rsi,[rip+0xfffffffffc32edce]        # 7d2a5c ', ' 44a3c91:\tmov    edx,0x9', ' 44a3c99:\tcall   46676a0 ', ' 44a3cad:\tlea    rsi,[rip+0xfffffffffc32edb1]        # 7d2a65 ', ' 44a3cb7:\tmov    edx,0xc', ' 44a3cbc:\tcall   4643ed0 ', ' 44a3cd0:\tlea    rsi,[rip+0xfffffffffbfb0cd9]        # 4549b0 ', ' 44a3cda:\tmov    edx,0x10', ' 44a3ce2:\tcall   4648c20 ', "0x7d0c10 b'm'", "0x7d2a5c b'half_life'", "0x7d2a65 b'max_slippage'", "0x4549b0 b'max_n_depositors'", '$ python3 tools/vaults_registry_i3925.py --overlaps   (re-run 2026-12-17 with the committed tool; replaces an earlier', '  step that ran an uncommitted personal script, review finding on 3e52421754)', 'node115 window overlaps: 0', '$ python3 -m unittest tests.test_vaults_i3925_mode_enum_json_115', '...', '----------------------------------------------------------------------', 'Ran 3 tests in 3.281s', '', 'OK']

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


if __name__ == "__main__":
    main()
