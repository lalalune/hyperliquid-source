#!/usr/bin/env python3
"""RE-011 #3922: interpret the node #115 receipt `effectiveGasPrice` over 128-bit boundaries.

Static and offline: tools/x86_115.py decodes the pinned hl-node bytes; nothing is executed.
The harness is the Receipt class of RE-011-i3922-receipt-logs/receipt.py (target code for the
assembler 0x171f7e0, the builder 0x16c1830 and the receipt writer 0x299db20; hooks only for
the allocator, memcpy/memset, the signer recovery and panic entries). This script adds vectors
that drive the builder's price dispatch (jump table 0x47c43c at 0x16c305f) at the u64/u128
edges and the equality boundary of the EIP-1559 rule, and target mutations of that rule.

Price arms (tag -> arm): 0 -> 0x16c306f (u128 at tx +0x40), 1 -> 0x16c31b1 (u128 at +0x50),
2 -> 0x16c30e4, 3 -> 0x16c314c, 4 -> 0x16c3079. Each dynamic arm reads the max fee (u128,
tx +0x50) and the priority fee (u128, +0x60) and the base fee Option<u64> the builder copied
from its input +0x00/+0x08 (0x16c1952/0x16c194d to 0x50(%rsp)/0x48(%rsp)):
  None             -> max fee
  Some(b)          -> headroom = max fee - b, clamped at 0 (sub/sbb, cmovb x2)
                      tip >= headroom (cmp/sbb, jae) -> max fee
                      else tip + b (add/adc; carry panics at alloy-eips eip1559/helpers.rs:24:13)
The result is stored as a u128 at builder output +0x1c0/+0x1c8 (0x16c325a/0x16c3261).

    python3 -B effective_price.py            # print the vectors as JSON lines
    python3 -B effective_price.py --check    # compare with effective_price_vectors.jsonl, run mutations
"""

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-011-i3922-receipt-logs"))
import x86_115 as x  # noqa: E402
import receipt  # noqa: E402

U64, U128 = 2**64 - 1, 2**128 - 1
ARMS = {2: 0x16C30E4, 3: 0x16C314C, 4: 0x16C3079}  # dynamic-fee arm per transaction tag
# Instruction addresses per arm (tag 3 uses short branches, so the offsets differ):
# base-fee tag test `cmpq $1, 0x50(%rsp)`, the two clamping `cmovb`, the `jae` choosing the max
# fee, the `adcq $0` of tip + base.
ARM_SITES = {
    2: {"cmp": 0x16C30EC, "cmovb": (0x16C3114, 0x16C3118), "jae": 0x16C312A, "adc": 0x16C3133},
    3: {"cmp": 0x16C3154, "cmovb": (0x16C3178, 0x16C317C), "jae": 0x16C318E, "adc": 0x16C3193},
    4: {"cmp": 0x16C3081, "cmovb": (0x16C30A9, 0x16C30AD), "jae": 0x16C30BF, "adc": 0x16C30C8},
}
ARM_INSNS = {  # bytes at each site (jae: long `0f 83` or short `73`)
    "cmp": "48 83 7c 24 50 01",
    "cmovb": ("48 0f 42 fa", "48 0f 42 f2"),
    "adc": "48 83 d0 00",
}
ARM_READS = "48 8b 5a 50 4c 8b 72 58"  # arm start: max fee u128 at tx +0x50
TIP_READS = "48 8b 42 68 48 8b 4a 60"  # priority fee u128 at tx +0x60 (after the tag test)
HEADROOM = "31 d2 48 89 de 4c 8b 44 24 48 4c 29 c6 4c 89 f7 48 83 df 00"  # max - base (sub/sbb)


def jcc(site, image, cond):
    """Patch the jae at `site` to the condition code `cond` (0x2 jb, 0x7 ja), long or short form."""
    raw = bytes(image.blob[image.offset(site):image.offset(site) + 2])
    return {site + 1: 0x80 | cond} if raw[0] == 0x0F else {site: 0x70 | cond}


def mutations(image):
    sites = ARM_SITES.values()
    nop4 = (0x0F, 0x1F, 0x40, 0x00)
    return {
        # `cmpq $1, 0x50(%rsp)` -> `cmpq $0`: Some(base) takes the max fee path and None the rule
        "base-fee-tag-test-inverted": {a["cmp"] + 5: 0x00 for a in sites},
        # both `cmovb` of the headroom clamp become 4-byte nops: a max fee below the base wraps
        "headroom-clamp-removed": {c + i: b for a in sites for c in a["cmovb"] for i, b in enumerate(nop4)},
        # `jae` -> `jb`: the max fee / tip + base choice inverted
        "tip-vs-headroom-jae-to-jb": {k: v for a in sites for k, v in jcc(a["jae"], image, 0x2).items()},
        # `jae` -> `ja` (CF=0 and ZF=0, ZF from the high-word `sbb`): an equal tip takes tip + base.
        # With headroom 20 - 10 and tip 10 that sum is the max fee again, but with a max fee below
        # the base fee (headroom clamped to 0) and tip 0 it is the base fee: those rows catch it.
        "tip-vs-headroom-jae-to-ja": {k: v for a in sites for k, v in jcc(a["jae"], image, 0x7).items()},
        # `adcq $0, %rax` -> `addq $0, %rax`: the carry of tip + base into the high word is dropped
        "sum-carry-dropped": {a["adc"] + 2: 0xC0 for a in sites},
        # legacy arm `movl $0x40, %eax` -> `$0x50`: the legacy price read from the wrong word
        "legacy-price-offset-0x50": {0x16C3070: 0x50},
    }


EXPECTED_BYTES = {
    0x16C305F: "48 8d 0d d6 93 db fe",          # leaq 0x47c43c: price jump table
    0x16C306F: "b8 40 00 00 00",                # tag 0: gas price u128 at tx +0x40
    0x16C31B1: "b8 50 00 00 00",                # tag 1: gas price u128 at tx +0x50
    0x16C31B6: "48 8b 1c 02 4c 8b 74 02 08",    # 16-byte price read
    0x16C194D: "4c 89 64 24 48 48 89 7c 24 50",  # base fee value / tag to 0x48 / 0x50(%rsp)
    0x16C186C: "48 8b 3e 4c 8b 66 08",          # tag = input +0x00, value = input +0x08
    0x16C325A: "49 89 9f c0 01 00 00 4d 89 b7 c8 01 00 00",  # u128 result at output +0x1c0
}
LOCATIONS = {0x16C30D8: 0x63F46E0, 0x16C3143: 0x63F48C0, 0x16C319F: 0x63F47D0}  # leaq Location


def case(name, kind, max_fee=0, tip=0, base_fee=10, gas_price=None, blobs=1):
    tx = {"kind": kind}
    if gas_price is not None:
        tx["gas_price"] = gas_price
    else:
        tx.update(max_fee=max_fee, priority_fee=tip)
        if kind == "eip4844":
            tx["blobs"] = blobs
    return receipt.case(name, [{"logs": [], "cumulative": 21_000}], tx=tx, base_fee=base_fee)


def vectors():
    out = []
    for kind in ("eip1559", "eip4844", "eip7702"):
        rows = [
            ("max-fee-above-u64", 2**64 + 5, 3, 10),               # 13
            ("sum-carries-into-high-word", 2**100, U64, U64),      # 2**65 - 2
            ("tip-equals-headroom", 20, 10, 10),                   # 20
            ("tip-one-below-headroom", 20, 9, 10),                 # 19
            ("tip-u128-max", 50, U128, 10),                        # 50, no overflow
            ("zero-base-fee", 100, 3, 0),                          # 3
            ("zero-tip", 100, 0, 10),                              # 10
            ("sum-u128-max-minus-1", U128, U128 - U64 - 1, U64),   # 2**128 - 2
            ("max-fee-below-u64-max-base", 5, 0, U64),             # 5
            ("no-base-fee-u128", 2**127, 1, None),                 # 2**127
        ]
        out += [case("%s-%s" % (kind, n), kind, m, t, b) for n, m, t, b in rows]
    out.append(case("legacy-price-2-pow-64", "legacy", gas_price=2**64))
    out.append(case("eip2930-price-2-pow-127-plus-1", "eip2930", gas_price=2**127 + 1))
    out.append(case("legacy-price-u128-max", "legacy", gas_price=U128))
    return out


def effective(json_text):
    key = '"effectiveGasPrice":"'
    start = json_text.index(key) + len(key)
    return json_text[start:json_text.index('"', start)]


def run_all(image, cases, patch=None):
    rows = []
    for c in cases:
        r = receipt.Receipt(image, patch).run(c)
        out = r["receipts"][0]
        r["effectiveGasPrice"] = effective(out["json"]) if out.get("outcome") == "ok" else out["outcome"]
        rows.append(r)
    return rows


def check_static(image):
    blob = image.blob
    relative = image.relative()

    def at(va, n):
        return bytes(blob[image.offset(va):image.offset(va) + n])

    checks = 0
    for va, text in EXPECTED_BYTES.items():
        want = bytes.fromhex(text)
        assert at(va, len(want)) == want, (hex(va), at(va, len(want)).hex())
        checks += 1
    table = 0x47C43C
    targets = [table + int.from_bytes(at(table + 4 * i, 4), "little", signed=True) for i in range(5)]
    assert targets == [0x16C306F, 0x16C31B1, ARMS[2], ARMS[3], ARMS[4]], [hex(t) for t in targets]
    checks += 1
    for tag, arm in ARMS.items():
        sites = ARM_SITES[tag]
        assert at(arm, 8) == bytes.fromhex(ARM_READS), hex(arm)
        assert at(sites["cmp"], 6) == bytes.fromhex(ARM_INSNS["cmp"]), hex(arm)
        # the tag test is followed by a jne (long or short), then the priority fee reads
        jne = at(sites["cmp"] + 6, 2)
        tip_at = sites["cmp"] + 6 + (6 if jne[0] == 0x0F else 2)
        assert jne[0] == 0x75 or jne == b"\x0f\x85", hex(arm)
        assert at(tip_at, 8) == bytes.fromhex(TIP_READS), hex(arm)
        assert at(tip_at + 8, 20) == bytes.fromhex(HEADROOM), hex(arm)
        for site, text in zip(sites["cmovb"], ARM_INSNS["cmovb"]):
            assert at(site, 4) == bytes.fromhex(text), hex(site)
        jae = at(sites["jae"], 2)
        assert jae[0] == 0x73 or jae == b"\x0f\x83", hex(sites["jae"])
        assert at(sites["adc"] - 3, 7) == bytes.fromhex("4c 01 c1 " + ARM_INSNS["adc"]), hex(arm)
        checks += 1
    for site, loc in LOCATIONS.items():
        assert site + 7 + int.from_bytes(at(site + 3, 4), "little", signed=True) == loc
        name_len, line, col = int.from_bytes(at(loc + 8, 8), "little"), *[int.from_bytes(at(loc + o, 4), "little") for o in (16, 20)]
        assert at(relative[loc], name_len).endswith(b"z_vendor/alloy-eips/src/eip1559/helpers.rs") and (line, col) == (24, 13)
        checks += 1
    # every arm's carry path calls the add-overflow panic through slot 0x64df520 at 0x16c31a6
    assert at(0x16C31A6, 6) == bytes.fromhex("ff1574c3e104") and relative[0x64DF520] == 0x1681DA0
    checks += 1
    return checks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    checks = check_static(image)
    cases = vectors()
    rows = run_all(image, cases)
    if not args.check:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    print("static checks: %d passed" % checks)
    expected = [json.loads(line) for line in (HERE / "effective_price_vectors.jsonl").read_text().splitlines()]
    if rows != expected:
        for a, b in zip(rows, expected):
            if a != b:
                print("MISMATCH got", a["name"], a["effectiveGasPrice"], "expected", b["effectiveGasPrice"])
        return 1
    print("vectors: %d receipts equal to effective_price_vectors.jsonl" % len(rows))
    unnoticed = 0
    for name, patch in mutations(image).items():
        changed = sum(a != b for a, b in zip(rows, run_all(image, cases, patch)))
        print("mutation %-30s changes %d of %d receipts" % (name, changed, len(rows)))
        unnoticed += changed == 0
    return 1 if unnoticed else 0


if __name__ == "__main__":
    sys.exit(main())
