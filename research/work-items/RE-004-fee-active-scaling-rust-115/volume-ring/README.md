# RE-004 #3913 — signed compact volume lookup and default insertion

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9f93ccd7cdcd5c24e46c6bc4c4be865dd895edeb. MIT. Rust
src/node115-fee-active-scaling/lib.rs at this packet's introduction
ca365db25801e11b85f5576fe85636fd547bf8424f454522125a7ce84d5900c1.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM
22.1.2, GNU readelf 2.42. From the repository root at this change.
Only the independent Rust client runs natively.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/volume-ring
s=src/node115-fee-active-scaling/lib.rs
python3 -B $q/check_ring.py | diff -u $q/offline.log -
python3 -B $q/extent.py | diff -u $q/bodies.jsonl -
rustfmt --edition 2021 --check "$s" "$q/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price priced-dispatch/check_call fill-volume/check_volume; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -
done
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: fill-volume stubbed both key maps with a single
preselected pair each. The new compact_volume primitive resolves a
key from ordered rows, inserts a vacant pair or reports promotion.
The fill caller still uses VolumeLedger for ownership.

Runtime logs: [offline.log](offline.log) records the paired direct
calls at ELF VAs 0x3c10f86 and 0x3c110c7 within the verified
[0x3c10000,0x3c1128e) FDE, callee extents, instruction bytes,
fixture digests and traces. Both 0x3cd6230 and 0x3cd2dd0 call
0x4551c20. Its setl, setg and cmovg compare signed dwords on each
side of a wrapped deque. RAX indicates absence and RDX the logical
index. Only absence above length 63 takes the conversion branch.
There the check stops at 0x3cd63de or 0x3cd2f7e and verifies the
old header passed to conversion.

## Implementation and comparison

The two entry consumers 0x3f18230 and 0x3f163b0 zero both words
of a vacant row, call 0x4548860 or 0x4545c00 and return the row
address plus eight. The replay follows both through 0x4574dc0,
modeling imported memmove at 0x64df568 by a snapshot copy.
A seven-unit write through the result tests pointer selection.
Compare logical rows, search outcome and first slice length with
alloc::collections::VecDeque. Unique signed keys, spare capacity,
lengths 0 through 64 sampled at ten sizes and up to four head
positions per size. No Cargo dependency changes.

[bodies.jsonl](bodies.jsonl) retains two complete compiler candidates
for [0x4551c20,0x4551d60). Both reproduced across two builds.
The by-key variant differs at 119/320 offsets. The implemented
comparator emits 306 bytes, so no aligned count for that variant.
No masks, padding or registration. The search uses alloc with a
specialized comparator. Its source attribution remains open.

## Results and limitations

Test results: 1,947 distinct cases agree for each of two target
paths and both Rust optimization levels. Per path 795 insertions,
276 promotion stops and 876 hits. Unsigned ordering changed 1,162,
a late promotion changed 276 and nonzero defaults changed 795.
Seven focused tests and fifteen previous log comparisons cover
regressions. No claim about allocation, unwinding, tree conversion,
or full fee identity. No gate requested. Next connect compact
entries to the fill tail with retained map state across aliases.
