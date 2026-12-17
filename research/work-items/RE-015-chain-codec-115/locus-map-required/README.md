# RE-015 #3909 Locus required fields through the map exit

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1f6aa37dcdf29a3ff75f63c4c52fccef12fccf0c.

## Reproduce

From repository root at this revision on Linux x86-64 with Python 3.12,
Capstone 5, binutils 2.42 and Rust 1.95.0

```sh
mkdir -p work
q=research/work-items/RE-015-chain-codec-115/locus-map-required
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records versions, hashes, selected instructions and raw bytes
in ELF VA coordinates. The full FDEs [0x1f7e100,0x1f82681) and
[0x4112920,0x4116e5e) decode completely. Starting at the no-key edges
from locus-map-completion the replay follows the ordered guards through
assembly starts 0x1f8141a and 0x4115c2a. Each missing required arm
references its own three-byte field slice and template 0x4325c4 before
calling 0x2e31fb0 or 0x46f32c0. The uaR and msc alternatives rejoin
without a diagnostic. The blp present arm copies 0x150 bytes through
slot 0x64df508 before the qus test. Successful copy is assumed.

## Implementation and comparison

Previously the map visitor stopped after pdl with the brace pending.
Independent MIT Rust MapProgress::resume_checked in
src/node115-chain-name-codec/src/locus.rs now combines actual chain
parsing with the remaining seven required checks and the existing
position and delimiter logic. Sibling readers supply presence.
The oracle uses field pool addresses, branch order, message bytes and
the static chain visitor interpreter. Both sites times four names times
8192 sibling masks matched (65536/65536) including cursor, depth, slot,
first failure, position and success. Tag, depth, line, column, message
and final mask mutations failed. An initial mask control used the first
row length on the last row and missed the mask. Replay uses the final
input length. The Rust test also checks a sibling handoff and overflow.

## Results and limitations

34 tests, formatting, Clippy, previous probes, two equal optimized builds
and the existing two raw 558-byte visitor comparisons passed. The
locus-map-chain visitors.json comparison is unchanged. No captured
execution, new compiled placement, complete sibling readers, allocation,
cleanup, helper closure or gate claim. Next derive the optional defaults
and their destination offsets without inventing uninitialized bytes.
