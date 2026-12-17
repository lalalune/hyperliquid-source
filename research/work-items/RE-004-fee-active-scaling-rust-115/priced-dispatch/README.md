# RE-004 #3913 — priced fill to the distributor call

Fees. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 45e07cc141a856fe6a2bf4e61c87fcb41e33d508. MIT.
Rust source src/node115-fee-active-scaling/lib.rs SHA-256
8fcd691bb174368b0b3fb9ee1853d1b45e29e6f217ca09be859ad5f07fd241ee.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 LLVM 22.1.2 edition 2021. Static offline instruction
evaluation over synthetic memory. Only compiled Rust fixtures run.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
s=src/node115-fee-active-scaling/lib.rs
q=$p/priced-dispatch
python3 -B $q/check_call.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check "$s" "$q/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -
done
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: previously pricing stopped at the first decision, and
the ledger driver supplied credit directly. FillInput::dispatch now
computes credit from the header and returns the call arguments including
the active 120-byte record. Previously a present empty list with zero
remaining was indistinguishable from an absent one in FillDistribution.

Runtime logs: [offline.log](offline.log) records ELF VA instructions,
FDEs, relocations, visited edges, sample traces, build and stream digests.
Within [0x3c10000,0x3c1128e), 0x3c10617 saves the selected identity
independently of the peer-first ledger order. At 0x3c10bc9 the direct
call to 0x3c1ae50 receives entry RCX in RDI, that user via RSI, the
quote key in RDX and the record at stack +200 via RCX. Bytes 36..40
and 92..96 (half-open) are padding. Skip 8..36 if the normalized low
bit is zero and 48..92 if the header is absent. Otherwise both +40
and +56 carry the cloned length. Empty present clones have address 8.

## Implementation and comparison

The oracle follows the decimal and mode helpers from entry, substitutes
ledger helper returns, allocation and copy, and checks both final words,
ordered events, stops, scaled amount and active arguments. Synthetic
slots can alias by identity. The check stops at the call or kind-2 join.
All names and valid sorted-map assumptions are projections.

## Results and limitations

Test results: 1,680 traces matched at opt0 and opt3 including 752 calls,
240 bypasses and 167 each of allocation and size failure. Substituting
scaled for credit changed 536 traces. Zeroing the packed capacity changed
334. Seven focused tests, thirteen regression logs, formatting and
Clippy passed. No native byte comparison, masks, new dependencies or
gate. Map internals, copy contents, distribution effects and unwinding
are outside this comparison. Next trace the two volume paths after
normal return and bypass.
