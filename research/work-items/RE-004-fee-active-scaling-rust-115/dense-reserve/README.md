# RE-004 #3913 — dense volume table replacement and resumed insertion

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 562e3a056d04bda6dc214d647c6a1696351d9063. MIT.
Independent src/node115-fee-active-scaling/lib.rs at this step
59dcf5466a0cfdbc15467f691f45dcee3a93659e2facfafbc620d65080b7765a.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42, rustc 1.95.0 LLVM 22.1.2. No new dependencies.

```sh
set -eo pipefail
mkdir -p work
d=research/work-items/RE-004-fee-active-scaling-rust-115
s=src/node115-fee-active-scaling
q=$d/dense-reserve
python3 -B $q/check.py | diff -u $q/offline.log -
readelf -rW artifacts/node/115/hl-node | grep 00000000064e6340
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo clippy --offline --locked --manifest-path $s/Cargo.toml -- -D warnings
python3 -B tests/test_fee_active_scaling115.py
for r in user-probe/probe mapped-fill/caller; do python3 -B $d/$r.py | diff -u $d/${r%/*}/offline.log -; done
python3 -B $d/sparse-reserve/check.py >work/sparse-after-dense.log
diff -u <(grep -v '^opt 3 mutant True' $d/sparse-reserve/offline.log) <(grep -v '^opt 3 mutant True' work/sparse-after-dense.log)
sha256sum -c $q/MANIFEST.sha256 $d/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: Vec-backed VolumeTable::resolve in the mapped fill
path now continues past Rehash for dense insertion. Fixed arrays and
slices still stop there because they cannot receive replacement buffers.
Earlier linked comparisons for hashbrown and IndexMap and the Python
ledger push model do not perform this Rust fill state transition.

Runtime logs: [offline.log](offline.log) retains the four FDEs, caller
bytes, input/output digests and first counterexamples. Entry 0x471800b
calls push 0x3ec7a90. At 0x3ec7b64 ff15d6e76102 uses GOT 0x64e6340,
R_X86_64_RELATIVE addend 0x3ee1cc0. Reserve ends at 0x3ee2461.
The dense path at 0x3ee1d15 chooses max(capacity+1,items+1).
For power-of-two tables with items within capacity this doubles
bucket count, including 4 to 8. The 16-byte group scan at 0x3ee2180
selects the lowest full bit first. 0x3ee21d8 checks row bounds before
0x3ee21f2 reads the stored hash at +80. 0x3ee2293 stops when the
original item count is exhausted. Header replacement starts at
0x3ee22e5. A bad row reaches Location 0x647a8e0 via 0x3ee23cd.

## Implementation and comparison

The ledger_maps_115 and ledger_push_115 interpreters read static ELF
instructions, with 30000 steps per push-side function and synthetic
allocator, memory primitives and release. Only independent Rust fixtures
run natively. Compare return or bounds index, controls including mirrors,
active bucket indices, growth, items, row order, identities, hashes and
default volumes. Mask inactive bucket words to zero on both sides since
the fresh allocation leaves them undefined. Exclude pointers and padding.
Invalid indices and count mismatches distinguish branch order without
asserting these states occur on chain.

## Results and limitations

Test results: 288/288 at opt0 and opt3 across 4 through 128 original
buckets. 216 returns including 72 short counts skipping a bad trailing
bucket and selecting a prior row, 72 bounds failures retaining the old
table. Reverse physical scan breaks 116, vector length breaks 72 and
masking stored hashes to the old size breaks 152. The initial vector
length mutant borrowed the original rows while lent to the new view.
The tested mutant reads the same vector through that view.

Sparse replay still passes 224/224 and kills all three mutants. Only
its threshold mutant output changed (120 differences as before, new
SHA-256 c15e04172be817bbed002b79f48413036ab9710b1cbf060ab86cbc1742deff4b)
because it now takes dense replacement instead of stopping at Rehash.

No claim for allocation failures, malformed layouts, hash generation,
machine code identity or a new registry window or gate. Next trace
0x3ec7a90 row vector growth including the exact-size retry and preserve
the published bucket on allocation failure.
