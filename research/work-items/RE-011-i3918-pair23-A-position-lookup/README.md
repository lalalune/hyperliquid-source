# RE-011 #3918 position reads from captured EVM state

Component `evm` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference revision is `979e2fa219541d989738686f494d3d5c00d0d557`.
The bounded question is which state bytes determine the five-word response
of `0x0800` and `0x0813` outside the existing singleton tree-hit path.

## Evidence

Change types: non-ui
Test results: [offline.log](offline.log) records 36 debug and 14 release tests, 760 additional address lookups and the Linux x86-64 release library build. [metrics.json](metrics.json) records the denominators.
Proof of change: [before.log](before.log) shows the provider handoff instead of each expected hit in all three new ring and index tests. The patched snapshot dispatch passes those tests and three new default-position tests in both profiles.
Runtime logs: [target.log](target.log) contains static FDEs, relative relocations and selected Intel disassembly with instruction bytes. Only the independently built Rust ran.

All addresses below are unrebased ELF virtual addresses. The script
[extract.sh](extract.sh) checks the artifact digest before extraction.
The two dispatch slots at `0x646e4f8` and `0x646e518` select
`0x38e1060` and `0x38e41f0`. Both call `0x38bebf0` at
`0x38e139a` and `0x38e44d2`. See the earlier
[position tree path](../RE-011-i3918-precompile-routing/position-tree-hits/README.md)
for market checks and ABI output stores.

### User and position selection

* `0x38bec7f` passes the map at row +0x60 to `0x4716be0`. Count 0
  returns null, count 1 compares the address inline and larger counts
  call `0x4717440` then `0x3ee6740`. The two hash seeds are at map
  +0x38 and +0x40. The probe uses map +0x18 for its control pointer,
  +0x20 for the mask and the high seven hash bits for the search byte.
  It compares 16 lanes, checking each matching index at control minus
  eight times (bucket + 1). At `0x3ee67cb` the index scales by 0x98.
  The 16+4 address bytes start at entry +0x80. A group containing 0xff
  ends a miss after all matching lanes are tried. Otherwise the step
  grows by 16. Bounds failure reaches the panic call at `0x3ee6869`.
* The fallback at `0x64fda80` resolves to `0x44e9f40`, whose first
  four words describe an empty deque. Through the relocation at
  `0x64e7b48`, `0x42051d0` selects a tree for first word 2^63 and
  calls `0x455cb20` otherwise. The deque stores capacity, base, head
  and length. When length exceeds capacity minus head, the key at
  physical slot zero determines which side to search. The hit loads a
  64-byte value at base + 72 times physical index + 8. The Rust lookup
  searches the selected physical slice directly. It requires no bytes
  for unvisited values.
* `0x38becbb` and `0x38bedde` select fields +16, +48, conditional
  +8, +4 and the byte tag. Field +8 contributes zero for tag zero.

### Missing positions

* `0x42052bf` calls `0x420adb0`. After group and market checks the
  latter reads the group's market vector at row +8. A 32-byte market
  has a u32 table ID at +0x18 and a mode byte at +0x1c. The indirect
  call at `0x420ae0c` uses slot `0x64e6dc0` to reach `0x3c43150`.
* IDs below 50 select the map array at `0x64fb8f0`. The retained
  [initializer proof](../RE-007-risk-builtin-tier-init/README.md)
  explains why slot zero is empty and other built-in slots have one
  tier with leverage equal to their index. [target.log](target.log)
  includes the initializer relocation, loop and stores.
* Other IDs select a map at row +0x30. Its tree keys are u32 values
  at node +0x2c8, with count +0x2f6 and children +0x2f8. Its alternative
  calls `0x4556c50`, a 72-byte deque search ignoring padding after
  each u32 key. Both give a 64-byte value with an inline tier map at
  +0x18. A missing table reaches the unwrap at `0x3c432e7`.
* `0x420ae12..0x420af16` selects the first tier by descending left
  children at +0x1c8 to a leaf with count +0x1c2, or by using the
  head of a 40-byte deque with its value at +8. Empty gives 3. A
  nonempty first value contributes its +0x18 low byte capped at 20.
  The mode is tested for nonzero. The projected default is therefore
  three zero words, leverage and a 0/1 mode word. Names are inferred
  from these operations and the [metadata comparison](../RE-004-i3908-perp-and-spot-meta-wave2/README.md).

## Implementation and comparison

`src/evm/src/precompiles/position.rs` implements the lookups.
`src/evm/src/precompiles.rs` shares the bounded control-group probe
with spot reads and retains the existing gas checks and ABI encoder.
The code reuses the existing `core_writer_gate::sip13` for the same
`0x4717440` hash operation. No manifests, dependencies or gates changed.

`src/evm/tests/position_snapshot.rs` exercises all valid heads and
lengths for capacities 1 through 12, all stored keys, every intervening
gap and both gas boundaries. It covers all 50 built-in IDs, two nonzero
mode values beyond 1, independent corruption of each address byte, index
collisions, removed and empty lanes, invalid indices, custom tree and
deque maps, truncation, invalid heights, lengths and pointers.
[snapshot-index.rs](snapshot-index.rs) reuses the existing
[address lookup vectors](../RE-011-i3918-corewriter-user-gate/README.md)
with the observed 0x98 entry stride, each row marked in its second
output word. Their expected indices come from the related `0x3ed26e0`
probe. They cross-check compatible lookup semantics. No position
callback was executed.

## Reproduce

Run at the repository root with GNU binutils and Rust 1.95.0 including
the Linux target. [offline.log](offline.log) contains tool versions and
input hashes. Test execution was on aarch64-apple-darwin. Local build
prefixes have been removed from output. Only the Linux library was
cross-compiled. Timings and artifact hashes may vary with build paths.

```sh
q=research/work-items/RE-011-i3918-pair23-A-position-lookup
(cd "$q" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
bash "$q/extract.sh" > "$tmp/target.log"
diff -u "$q/target.log" "$tmp/target.log"
export CARGO_BUILD_JOBS=1
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/evm/Cargo.toml $flag --test position_snapshot --test spot_snapshot --test read_dispatch --test core_writer_ust_hashed_115
done
cargo +1.95.0 build --offline --locked --manifest-path src/evm/Cargo.toml --quiet
rustc +1.95.0 --edition=2021 "$q/snapshot-index.rs" --extern evm=src/evm/target/debug/libevm.rlib -L dependency=src/evm/target/debug/deps -o "$tmp/snapshot-index"
"$tmp/snapshot-index"
cargo +1.95.0 test --locked --offline --manifest-path src/evm/Cargo.toml --test spot_dense --test spot_book --test spot_pair --test spot_read --test integer_read
cargo +1.95.0 build --locked --offline --manifest-path src/evm/Cargo.toml --target x86_64-unknown-linux-gnu --release
```

To reproduce the original three failures, in a disposable copy of the
reference revision replace only `src/evm/tests/position_snapshot.rs`
with the first 286 lines of the proposed test file, before the default
tests. Run `cargo +1.95.0 test --offline --locked -q --manifest-path src/evm/Cargo.toml --test position_snapshot`.

## Results and limitations

The adapter assumes well-formed immutable maps and normal initialization.
A selected malformed field or native panic branch produces
`SnapshotRead::Unavailable`. For compatibility a zero market vector
on a miss, or an absent index with both control pointer and mask zero
on a multi-user map, leaves the existing external provider responsible.
Unrelated fields and unused rows are not authenticated or validated.

No target execution, callback byte comparison, normalization masks,
new registered windows or gate change. The 1,782 and 1,676 bytes of
the two outer callbacks still need complete source builds and comparison
including their error paths and relocations. The next check is a rebuilt
callback against each FDE with the shared helper's call operand resolved.
Full VM identity, licensed fork integration and authenticated block replay
remain outside this packet.
