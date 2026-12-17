# RE-004 #3913 — physical user selection through fill volume writes

Fees and volume, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ecf5d2a260d7a9cd90c093800d066e3908c44a8a. MIT.
Independent src/node115-fee-active-scaling/lib.rs
701a5ee9988cd3f850e7a64aafcdd34ec0329663234f6538a214ad39ba80404d.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU
binutils 2.42, rustc 1.95.0 LLVM 22.1.2. Static ELF reads and
independently compiled Rust fixtures only. No dependencies added.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/mapped-fill
s=src/node115-fee-active-scaling
python3 -B $q/caller.py | diff -u $q/offline.log -
python3 -B $p/user-probe/probe.py | diff -u $p/user-probe/offline.log -
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo clippy --offline --locked --manifest-path $s/Cargo.toml -- -D warnings
python3 -B tests/test_fee_active_scaling115.py
sha256sum -c $p/MANIFEST.sha256 $p/user-probe/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: the tree-fill replay supplied two user addresses.
FillVolume::apply_mapped now selects physical rows from VolumeTable,
inserts missing users and keeps the selected index across totals
and lane writes. Lookup occurs again for the peer even on an alias.

Runtime logs: [offline.log](offline.log) records VA bytes, FDEs, calls,
states and input/output hashes. Caller [0x3c10000,0x3c1128e) reads
hasher words from state+0x3a8/0x3b0 and the vector pointer and count
from +0x378/0x380. The static replay checks the key, table, hash,
bucket and vector handed off at both 0x3c10d4c and 0x3c10f4c. The
user-probe interpreters re-evaluate the lookup and translate the
returned index to the caller arena. Each 112-byte row carries its
keyed index at +32, scaled and raw totals at +64/+72, hash at +80
and identity at +88. At 0x3c10f78 the caller adds 32 to the saved
pointer before 0x3c10f86. The aggregate uses state+0x4d0.

## Implementation and comparison

Inputs span two selectors, distinct and shared users, markers 0/255,
signed keys 2 and INT_MIN, four prices including the threshold pair,
and five initial states. Mode 0 starts empty. Modes 1–4 seed user one
at saturated totals. Modes 2 and 3 inject inconsistent counts 0 and
2. Mode 4 stops at the first user diagnostic. Returning diagnostics
continue through the key and aggregate writes. Rust receives hash
results from decoded 0x4717440 and its writer. With words 1806 and
456, both fixture keys have tag 42 and start at slot 15. Sample 40
wraps to slot zero and records opposite lanes for the two users.
In sample 8 the second append selects row zero, updating both lanes
there while the new row remains empty. Sample 12 stops after append
at index 2 before any aggregate write.

## Results and limitations

Test results: 320/320 identical at opt0 and opt3, comparing event order,
ledger cells, table controls and buckets, growth, items, physical row
order, hashes, identities, totals and all active key/value pairs.
224 returns, 64 diagnostic stops, 32 post-append bounds stops.
576 entry calls include 208 misses and 32 redirects to older rows.
Using the last row for keyed writes broke 36 traces, accepting a tag
without identity broke 72 and swapping lanes broke 72.

Hashing remains a callback in Rust. Distribution, allocator, copies,
diagnostic return and release use supplied contracts. No outer vector
growth, rehash, zero key, inactive payload, pointer identity, native
comparison, normalization, registration or gate claim. Next follow
the zero-growth EMPTY case from 0x3ec7a90 through 0x3ee1cc0 and
verify updated control and bucket selection on return.
