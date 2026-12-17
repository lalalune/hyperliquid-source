# RE-004 #3913 — raw secondary rows through both ledger writes

Component fees, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ccd8af91ecca960a3bf3003fdb4c7702c5552619. MIT.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
and LLVM 22.1.2. Static target analysis. Only independent Rust runs.

```sh
set -eo pipefail
d=research/work-items/RE-004-fee-active-scaling-rust-115
q=$d/row-credits
mkdir -p work
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows; do
python3 -B $d/$x.py | diff -u $d/${x%/*}/offline.log -
done
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $d/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence and implementation

Change types: non-ui

Proof of change: secondary_entry previously stopped at the row span.
SecondaryEntry::distribute in src/node115-fee-active-scaling/lib.rs
now consumes the span through a fallible reader and calls credit_secondary
for accepted rows and fallback. This connects raw scaling and ordered
partial stores, including repeated users. The structured fees distributor
and earlier fees-credit-distribution-115 packet already describe final balances.

Runtime logs: [offline.log](offline.log) preserves VA [0x3c1b12d,0x3c1b31a)
within FDE [0x3c1ae50,0x3c1b378), RIP constants, traces and hashes.
See [credit-stops](../credit-stops/README.md) for both 0x3c1a250 edges.
Row +8..+27 supplies the address. The cursor advances by 32 on skips
and calls. The oracle reconstructs binary64 lanes from the unpack
and subtraction constants, uses the 0x3c1b209 division before multiplying
by XMM3, and models both signed truncations plus bit selection. The
saved XMM3 at stack +0x30 survives the call while RCX takes R12 at
0x3c1b2ff. Borrow at 0x3c1b27a skips without consuming any balance.

At scaled total 100, numerator 29000 produces 28 and fallback 72.
At the greatest scaled multiple of 100, numerator 100000 rounds the
product to 2^64. The clamp selects UINT64_MAX, subtraction borrows
and the full 18446744073709551600 goes to fallback.

## Results and limits

Test results: Dependency-free edition 2021 rlib at opt0 and opt3 each
matched 8,664/8,664 traces of reads, lookups, hooks and six final words.
19 raw totals × two cursors × three seeds × four stop policies × 19
sequences. Using the shrinking balance corrupts 1,018 traces. Prior four
replays unchanged before live source hash update.

Assumes a fresh secondary_entry, default floating point environment and
returning primary path. Synthetic reads include wrapping addresses without
dereferencing target pointers. Reader failures are prefix probes. The
oracle projects ledger effects per credit-stops, abstracting map internals.
No native identity, masks, registration or gate requested. Next trace
the alternate caller at 0x3c10bc9 for row ownership and scaling provenance.
