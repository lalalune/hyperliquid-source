# RE-011 #3918 · seeded transient lookup through migration

evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1d4e918df6e9cd78b7bf9b0817c7386e53274069, MIT. Previous reserve.rs
4ecd23d8289fa6366e1570d1e0fdefb053905d52da3a2826c3e2a22b1f3e1f38
took final hashes and had no table-image lookup. The live source hash
is in address-growth-i3918 after replay. No captured code ran.

## Reproduce

From repository root with work/ and cached physical Cargo.lock dependencies.
Tool versions in offline.log. Both scripts build twice.

```sh
s=src/node115-transient-rollback-branches
r=research/work-items/RE-011-node115-transient-rollback-branches
p=$r/seeded-entry-i3918
python3 "$p/replay.py" | sed 's/[[:blank:]]*$//' >work/entry.log
cmp work/entry.log "$p/offline.log"
python3 "$p/candidate.py" >work/entry.json
cmp work/entry.json "$p/body.json"
for d in address-growth compact rehash-unwind bucket-release; do
 python3 "$r/$d-i3918/replay.py" >work/old.log
 cmp work/old.log "$r/$d-i3918/offline.log"
done
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
```

## Evidence

offline.log records ELF VAs (text offset VA minus 4096), FDEs and calls.
0x5be37c8 enters [0x5be1e70,0x5be1fc5). Two multiplies fold the first
two little-endian words XOR table+32 and shared[0], then the accumulator
XOR the zero-extended tail times shared[0]. This agrees with the zero-count
case of the writer at 0x5be2e00 plus finish in both reserve paths.
Matching tags precede the empty test even across wrap. Only 255 breaks
the search. A zero growth miss saves the original digest in R12 around
the indirect reserve(1) call at 0x5be1fb7. The new Rust returns the bucket
index on hits and preserves the digest and key on misses.

## Implementation and comparison

Two rustc -O runs compare the safe image to locked hashbrown 0.17.2
HashTable with physical::Address and foldhash 0.2.0 FoldHasher. Shared
word 0xc0ac29b7c97c50dd is the library fixed fixture. Four table seeds,
4 through 256 buckets, distributed inputs and identical-hash keys
(second word cancels shared) exercise all 20 bytes. Each build checks
5216 no-allocation hits, 72 null allocations then growth, and 16
compactions. Every live bucket, mirrored tag, row, count and capacity
is checked. Additive tail, shifted row and tombstone termination fail.
tests.log includes historical replays. Baseline catalogue-check reports
shared README.md drift. No shared files changed.

body.json gives fresh compiler-only hex for the existing physical
address_entry specialization, 335/341 raw, 341/341 placed with two
GOTPCREL fields and no masks. Reuse once as hashbrown dependency if
absent. The local 1869-byte reserve remains unmatched against 1083.
No byte identity claim for the safe image, native allocation or failure
handler reproduction, runtime seeds or gate. Next trace the vacant
row stores and inner-header handoff before restoring a nonzero word.
