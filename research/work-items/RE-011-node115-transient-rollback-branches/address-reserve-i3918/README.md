# RE-011 #3918 · evm · reserve an address before transient restoration

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4334796063ed29af1f600fd2fc0e18d112023408 lacked a physical vacant
address path. The physical crate now owns the outer HashTable and its
builder separately. This replaces the Transient alias so a lookup can
return a bucket and table on hit and reserve before returning on miss.
The crate has no in-tree consumers outside its own tests.

## Reproduce

From the repository root with cached locked dependencies and work/ present:

```sh
d=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/physical/Cargo.toml
for f in "$d"/*/replay.py; do python3 "$f" || exit 1; done
cargo test --manifest-path "$m" --offline --locked --release
cargo fmt --manifest-path "$m" --check
cargo clippy --manifest-path "$m" --offline --locked --all-targets -- -D warnings
```

## Evidence

offline.log records the full FDE [0x5be1e70,0x5be1fc5), ELF VAs with
.text file offsets VA minus 0x1000, tool versions, static disassembly and
two clean cargo rustc --release --offline --locked -- --emit=obj builds
via inner-remove-i3918/replay.py. At 0x5be37c8 the journal owner calls
this helper. A hit writes zero, bucket end and table at offsets 0/8/16.
A miss checks growth at +16, calls reserve for one if zero, and writes
table, hash and 20 address bytes at 0/8/16. These role names are inferred
from the consumer and the compiled match. The ordinary hashbrown 0.17.2
map entry API leaves capacity zero on an empty miss. tests.log covers
this negative, dropped reservations, full-table hits and misses, retained
hash and address, and replay of earlier slot behavior.

## Implementation and comparison

Controller candidate evm, shared hashbrown specialization, 341 bytes.
Raw SHA-256 efdc4ae7db4c4eab70b5be6eb2c8df7115033d6bc4cf4bc70794c1aa9b85d779,
335/341 equal. Placed 341/341 SHA-256
8e60a30b018c6384e4d43e174211ae5a076355ad35336507d7830af8e5b9275c.
Only signed GOTPCREL fields use slot minus field VA minus four.
At +0x14 the seed slot 0x64dfa78 resolves to 0x64ffe90. At +0x149
the slot 0x64e6d78 resolves to 0x5be16e0. Both ELF RELATIVE records
are checked. Two adjacent slot substitutions, a bit flip at each byte
and both length changes fail. No additional masks or vtable.

## Results and limitations

The local reserve body spans 1720 bytes versus 1083 in the target.
See RE-002-node115-hashbrown-revm-context-link for separate attribution.
No captured execution, allocator, seed initialization, whole ELF or gate
claim. Next connect the vacant and occupied paths to the inner insert
and compare the journal transitions across zero and nonzero words.
