# RE-004 #3913 — fill volume after distribution or bypass

Fees. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5cfde4e6e6448a437562a671cdc67d293720497f. MIT.
Rust source src/node115-fee-active-scaling/lib.rs SHA-256
172bce537296b6c91b18911e49787b5258578915e44fbb4f61b8bcc982c4d394.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
LLVM 22.1.2 edition 2021. From repository root. Only compiled Rust
fixtures execute natively. The target is static input.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
s=src/node115-fee-active-scaling/lib.rs
q=$p/fill-volume
python3 -B $q/check_volume.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check "$s" "$q/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price priced-dispatch/check_call; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -
done
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: the earlier Rust dispatch ended at the distributor call
or bypass. It discarded classification on bypass and kept only the
scaled quotient. Dispatch now returns a FillVolume continuation alongside
the optional call, retaining the flag's effects without extra probes.
Apply only after normal distribution and release, or directly on bypass.

Runtime logs: [offline.log](offline.log) includes ELF VA instructions,
FDEs, relocation checks, trace samples, stream digests and corruptions.
The replay continues priced-dispatch's synthetic state from entry
0x3c10000 through the return instruction at 0x3c11110 or an earlier
injected stop, within FDE [0x3c10000,0x3c1128e). The incoming edges
via 0x64e5b60 are recorded in RE-004-node115-fee-credit-dispatch-115.

## Implementation and comparison

0x3c10442 multiplies the raw and scaled amounts separately by
0x431bde82d7b634db. Upper halves shifted right 18 yield the respective
million-unit quotients. The raw shift is deferred to 0x3c10bf2.
0x3c10c09 selects the single-user path even when kind 2 skipped
distribution. Otherwise the repeated net threshold at 0x3c10da4
selects both or neither. With immutable sides, reuse the earlier decision.
The order here is selected then peer, reversing ledger order.

The key is the 32-bit suffix word at +632. The byte at +644 compared
with the original selector supplies the selected user's lane. The peer
gets the complementary lane. Below 1,000,000 scaled units the user loop
adds raw at +72 only. Otherwise it adds scaled at +64 then raw at +72,
then scaled to the per-key pair via +32. For quote key 1 and price
606061, multiplier 3, value 11, divisor 10 and factor 0.5, the scaled
amount is exactly 1,000,000. The 0x3c11031 join also selects aggregate
updates at state +0x4d0 for both-user paths and for single-user paths
with nonzero selector, including below threshold. Both aggregate words
are visited in scaled then raw order.

All six overflow edges use slot 0x64e4ea8 with location 0x6493948.
A returning hook saturates the affected word. The injected stops at
lookup and diagnostic boundaries compare prior writes including partial
pairs. Traces include the earlier ledger events and cells, normal clone
release argument assertions, volume events and ten volume words.
Aliased user identities, both selectors and marker 255 are included.

## Results and limitations

Test results: 3,072/3,072 traces matched at opt0 and opt3. 2,386 reached
the return and 686 stopped. Replacing raw with scaled credit changed
312, using the same peer lane changed 184, always aggregating single
users changed 450, and excluding equality from the scaled user add
changed 120. Seven focused tests, fourteen regression logs, formatting
and Clippy passed.

Names and map meanings are inferred. Valid immutable inputs, synthetic
lookup returns, successful distribution without side mutation and
returning release are assumed. No claim about map insertion internals,
unwinding, reachability of malformed fixtures or whole-function identity.
No native byte comparison or normalization, dependency or gate change.
Next resolve the paired lookup at 0x3c10f86 and 0x3c10f8e from actual
collection state, including insertion and existing-key cases.

Repository checks at the working revision passed make verify (7,180
manifests, 50,687 entries). make catalogue-check exited 2 with
`Stale catalogue: README.md; run make catalogue`. The shared README
and catalogue were untouched. Combined-tree validation is centralized.
