# RE-007 #3916 risk — filtered removal before live lookup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base 6a9984aa0bd04f792b44add464782c978c409fa4.

## Reproduce

From root on Linux with fresh work paths, GNU patch/binutils, Python and
rustc versions in results.txt. Only independent Rust runs natively.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-nested-key-iterator-source
for x in filtered-take filtered-take dispatch-drain deferred-growth borrowed-dispatch; do
    bash "$p/$x/replay.sh" "work/$x-$RANDOM" | diff - "$p/$x/results.txt"
done
bash "$p/inline-walk/build.sh" work/take-walk | diff - "$p/inline-walk/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
objdump -d -Mintel --start-address=0x4dca754 --stop-address=0x4dca888 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4ddbdca --stop-address=0x4ddbe77 artifacts/node/115/hl-node
```

## Evidence

Change types: non-ui

Proof of change: RE-006-twap-finish-115 stopped at the precheck contract.
The former dispatch probe cleared the whole filtered map in a callback.
State::take_filtered in dispatch.rs now removes just one child row and
prunes an empty group, including an already empty one on a key miss.
ELF VAs 0x5a10291 and 0x5a105a1 call the two helpers below with output,
owner, address and key. Both use owner+56, a 56-byte outer stride and
child header at +24. The child removal searches 96-byte pairs. On miss
only result byte 8 is interpreted (2). Valid inputs use 0 or 1 there.
The unrelated 104-byte live map remains separate.

Runtime logs: results.txt includes actual FDE ranges and full helper hex
for 0x5a11b80 and 0x5a11970, dependency hashes and reached entries.
The offline interpreter follows searches, removals and wrapped shifts.
Hooks supply memcmp, memmove and checked sized release. Each line hashes
into the aggregate with LF after full comparison of returned 88 bytes
or absence, surviving addresses, keys and all 88 bytes per survivor.

Test results: Two optimized builds agreed. Each helper matched 860 cases
with sizes 0,1,2,5,9, every child head, three addresses and two missing
neighbors, every key and two misses. All four marker/prune mutations
diverged. Three Cargo tests passed. Replayed drain and growth with updated
hashes. Extra search symbols and codegen units invalidate the single-object
selection in older probes. Borrowed-dispatch and inline-walk pin dispatch.rs
at e26f94411a178cc4f1ede94ac69d082ac5e83c24 to preserve their negatives.

## Limits

The tree transitions are inferred from the outer pre-search length below
32 at 0x4dca75d, failed search with length above 63 at 0x4dca82e and
inner post-removal length below 32 at 0x4ddbdd7. Tree operations, capacity,
unwind and invalid variants are outside the differential. No compiled
identity or gate requested. Next follow the return through both take
functions and connect the dispatch snapshot to the actual visitor.
