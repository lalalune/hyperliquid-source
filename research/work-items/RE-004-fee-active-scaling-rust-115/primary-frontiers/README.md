# RE-004 #3913 — ledger words visible at six primary diagnostic calls

Fees, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4b12198eff4326f57284464c52f7b9061971591d. MIT.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and LLVM 22.1.2. Static target decoding and arithmetic
interpretation only. Only the independently compiled Rust drivers execute.

```sh
set -eo pipefail
d=research/work-items/RE-004-fee-active-scaling-rust-115
q=$d/primary-frontiers
mkdir -p work
python3 -B tests/test_fee_active_scaling115.py
python3 -B $d/distribution-release/replay.py | diff -u $d/distribution-release/offline.log -
python3 -B $d/secondary-entry/replay.py | diff -u $d/secondary-entry/offline.log -
python3 -B $q/check_primary.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: Existing fees-credit-distribution-115 records hook locations
and final cells. The new apply_primary in src/node115-fee-active-scaling/lib.rs
joins raw scaling to the pre-hook word snapshots. Distinct call sites can
share a location and final balances can conceal missing diagnostics.

Runtime logs: [offline.log](offline.log) preserves raw ELF VA slices,
RELA records, toolchain, counts, example traces and comparison hashes.
See [secondary-entry](../secondary-entry/README.md) for the complete
distributor FDE [0x3c1ae50,0x3c1b378) and caller link.

| Hook VA | Arithmetic inferred from operands | Earlier completed stores |
|---|---|---|
| 0x3c1af76 | protocol add | none |
| 0x3c1b056 | gross minus rebate | payer +0x28 |
| 0x3c1b070 | remainder minus protocol | payer +0x28 |
| 0x3c1b08f | net add | payer +0x28 |
| 0x3c1b335 | primary paid add | payer +0x28 and +0x20 |
| 0x3c1b35c | recipient credit add | payer +0x28, +0x20 and +0x18 |

All six calls resolve through 0x64e4ea8 to FDE [0x4524e40,0x4524fb1).
EDI is zero. RSI identifies qtys/mod.rs line 835 for additions and
qtys/impl_wei.rs line 6 for subtractions. Observed return instructions
permit a conditional continuation model. No assumption of universal return.
The first borrow zeros EBX before the call and resumes at 0x3c1b05c,
so positive protocol triggers a second borrow. After that clamp,
0x3c1b07d adds zero, explaining the single observed direction at 0x3c1b080.

## Implementation and comparison

Test results: Independent no_std edition 2021 rlib with no dependencies,
opt0 and opt3 each match all 2,435 traces including every snapshot and final
word. Parent native.py computes the scaler result from 0x46a6860 instructions
for 405 raw records crossed with six ledger states plus five scaling failures.
The new Python interpreter reads decoded operands, flags and jumps across
79 visited arithmetic instructions. It abstracts the two 0x3f14bc0 lookup
returns at 0x3c1af3a and 0x3c1b103, skipping key construction and lookup.
No calls into the capture. Suppressing the second report after rebate borrow
fails 108 cases despite identical final words. The parent live source hash
was updated after replay of both preceding Rust comparisons.

## Limits

The selected words use synthetic cells. Map insertion, lookup failure,
hook side effects, unwind, secondary credit and ledger persistence remain
outside this test. No compiled identity, masks, registration or gate requested.
Next resolve the second ledger lookup in 0x3c1a250 and the order of its
stores when either addition overflows.
