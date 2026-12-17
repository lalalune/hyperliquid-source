# RE-004 #3913 — scaled secondary dispatch and row bounds

Fees, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36. MIT.

## Reproduce

Root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2.
Only reconstructed Rust runs. No network or captured execution.

```sh
set -eo pipefail
d=research/work-items/RE-004-fee-active-scaling-rust-115
q=$d/secondary-entry
mkdir -p work
python3 -B tests/test_fee_active_scaling115.py
python3 -B $d/distribution-release/replay.py | diff -u $d/distribution-release/offline.log -
python3 -B $q/replay.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: The previous raw scaler exposed cleanup only. The structured
fees crate takes an already constructed list. The new secondary_entry in
src/node115-fee-active-scaling/lib.rs connects successful scaling to the
actual cursor, exclusive end, total and fallback key before any row reads.

Runtime logs: [offline.log](offline.log) retains all original bytes in ELF VA
FDE [0x3c1ae50,0x3c1b378), two callee prefixes and comparison hashes.
[Caller](../distribution-release/README.md) at 0x4489d83 passes RCX.
0x3c1ae61 saves it in R15. Traversing direct branches and fallthrough
with calls assumed to return reaches all 293 instructions. The 13 record
operands via this register include no writes. Changing 0x3c1b13e to a
store fails the audit. R15 becomes the row cursor at 0x3c1b1d9.

Two interior pointers escape. RBP at 0x3c1afc4 addresses +0x10 for
0x4717440 and 0x4718060. R8 at 0x3c1b13a addresses +0x48, saved through
R14 across row credits and sent as RSI to 0x3c1a250 at 0x3c1b315.
The latter tests amount first, then hashes and copies 16+4 key bytes.
0x47174b4 passes length 20 to 0x45927a0. This narrows the header
assumption to indirect effects including aliases, helpers and unwind.
The scan covers explicit R15 memory operands only.

## Implementation and comparison

Test results: Independent no_std rlib, edition 2021, opt0 and opt3 each
match 4,931/4,931. The oracle uses 4,691 sealed scaler exits and 240
boundary tuples. Both 0x3c1af5e and 0x3c1b123 detect signed overflow
of zero minus +0x28. Only the minimum signed word suppresses +0x40
inspection. Zero total skips. Otherwise +0x30 plus (+0x38 shifted by
five) wraps at 64 bits. Equality at 0x3c1b1d0 still dispatches remainder.
Substituting +0x28 for length fails 2,134 cases. Malformed spans are
arithmetic probes only. The parent live source hash follows regression replay.

## Limits

No row reads, credit effects, native identity, normalization, registration
or gate claim. Next resolve which ledger stores precede each diagnostic
before secondary dispatch and how a returning diagnostic affects later calls.
