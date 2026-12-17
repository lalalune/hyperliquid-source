# RE-007 #3916 filtered nested keys with independent cursor selections

Component risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399 supplied only the unfiltered
two-phase Rust stream. Its Python filtered fixtures started with no active
child and shared one selection cell. The new Rust filtered_keys in
src/node115-oracle-nested-keys/src/lib.rs models a single filtered phase
including an existing child and a separately selected supplement.

## Reproduce

From repository root, Linux x86-64 with the versions in results.txt, run

```sh
d=research/work-items/RE-007-node115-nested-key-iterator-source/filter-cursors
bash "$d/replay.sh" | diff - "$d/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

The replay compiles only independent Rust and interprets verified ELF bytes
with the repository's static decoder. The probe supplies equivalent logical
inputs to the target fixtures. The target side wraps ring storage physically.
All trees here are leaves. No native execution of captured code.

## Evidence

Change types: non-ui
Test results: 3 existing Cargo tests pass. The optimized standalone Rust probe
agrees on 64 streams per walker including two terminal polls. See results.txt
for input hashes, complete streams, four decoded collector xrefs and exact
.eh_frame extents in ELF VA coordinates.
Proof of change: The 16 tree/ring combinations cross active, outer, child and
supplement storage with four selection triples. Modes 0 and 2 distinguish
three selections, including bit 63 and u64::MAX in mode 2. Mode 1 selects zero
and mode 3 misses. Redirecting active and supplemental pointers to the outer
cell changes all 32 distinct-selection streams per walker.
Runtime logs: results.txt from bash replay.sh as above, static offline only.

Raw instructions are retained in ../../RE-007-oracle-nested-map-115/instructions.tsv.
At 0x5acec5d (4d8b5648) and 0x5aceca2 (4d899698000000) opening a new child
copies state+0x48 to +0x98. The already active ring loads +0x98 at 0x5aceccf
and compares through it at 0x5acecfb (4c3b01). The supplement loads +0x100
at 0x5acef36 (498b8e00010000) before 0x5acefe7 (4c3b01). Tree paths compare
value+0x10 after 0x5139a50. The corresponding ring row field is +0x18.
The second body at 0x5acf070 independently passes the same matrix.

## Limits

These are logical outputs for stable maps. Distinct cells are synthetic
states, with no claim of caller reachability or economic meaning. No raw cursor
ABI, unwrap failures, allocator, compiled identity, masks or gate claimed.
Next trace the two vector collectors and their growth edges.
