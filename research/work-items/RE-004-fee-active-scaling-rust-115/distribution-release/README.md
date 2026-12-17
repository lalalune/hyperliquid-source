# RE-004 / #3913 — release after scaled fee distribution

Fees, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 399ff1ce74d33a614c172ad9851ce44f75fdc09a, including the preceding
[scaler unwind analysis](../overflow-unwind/README.md). MIT.

## Reproduce

Run at the root on Linux x86-64, Python 3.12.3, Capstone 5.0.7 and
rustc 1.95.0 (LLVM 22.1.2). Only the independent Rust drivers run.

```sh
set -eo pipefail
d=research/work-items/RE-004-fee-active-scaling-rust-115
q=$d/distribution-release
mkdir -p work
python3 -B $d/overflow-unwind/check.py | diff -u $d/overflow-unwind/offline.log -
python3 -B $q/replay.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: Previously scale ended at the first diagnostic or normal
return. The new scale_with_cleanup projects conditional sized releases through
both subsequent caller exits. Original ELF VA FDE [0x44896f0,0x448a362)
has LSDA 0x33b2fc. All three rows are decoded. Call 0x4489d52 has no local
landing pad. Only [0x4489d70,0x4489d88), including the 0x3c1ae50 call at
0x4489d83, selects 0x448a336. Therefore a scaling unwind does not also
take the caller's distribution cleanup.

R15 holds stack+0x120 for scaler destination RDI and distributor RCX.
The caller reads stack+0x148 and +0x150, corresponding to the scaler's
+0x28 and +0x30. Return uses two JE tests at 0x4489da2 and 0x4489da7.
Unwind uses signed JLE at 0x448a344. Thus 0x8000000000000001 selects
release on return alone. Both sites call the same sdallocx slot with
size shifted by five and zero flags. Raw wrap to zero at 2^59 does not
suppress a call. No validity of such an allocation is inferred.

Runtime logs: [offline.log](offline.log) includes original code bytes,
the signed branch, relocation records, two output hashes and mutation result.

## Implementation and comparison

Test results: The standalone no_std src/node115-fee-active-scaling/lib.rs
builds via rustc edition 2021 rlib at opt levels 0 and 3, without dependencies
or Cargo. Both replay all 4,691 parent sealed rows unchanged. For release
expectations replay.py combines their recorded exits with the static predicates
above and in the preceding packet. It adds eight raw counts crossed with
success and each of five overflow positions, including sentinel suppression.
Both builds match 4,739/4,739 rows. An unsigned nonzero unwind mutant fails
1,261 rows. The log retains branch samples, counts and full-stream hashes.
The parent live hash was refreshed after replay. Historical build records
still refer to the earlier source.

## Limits

These are conditional arguments only. The combined success prediction assumes
an unchanged header. distribution_cleanup separately accepts actual post-call
words. Panic strategy, allocation effects, business units and ledger writes
are outside the comparison. No original code executed, compiled identity
comparison, masks, registration or gate requested. Next trace the RCX aliases
in 0x3c1ae50 for writes affecting either header word before both exits.
