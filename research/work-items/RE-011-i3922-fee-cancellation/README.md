# RE-011 · #3922 · eth_feeHistory cancellation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, base 3830ae21c9. Which frame owns the percentile vector
before and after the fee-history handler suspends?

## Evidence

- Change types: non-ui
- Proof of change: A previously missing handler destructor at ELF VA 0x29ead00..0x29ead56 matches the [Rust ownership model](harness.rs). [Records](records.json) include the descriptor trace, FDE, hashes, raw differences, relocation destinations and exception table.
- Test results: Python 3.12, pyelftools 0.33 and rustc 1.95.0 on Linux x86-64. Two builds agreed. Substituting f32 for f64 changes the shift at byte +59. The verifier also rejects a short body, corrupted opcode, missing relocation and the log scan destructor.
- Runtime logs: [Offline comparisons and crate tests](offline.log). No target execution.

```sh
d=research/work-items/RE-011-i3922-fee-cancellation
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

In request poll 0x2d0bee0, the allocation and copy each use 760 bytes.
The LEA at 0x2d0c7cb selects 0x6445590. Its first slot points to the
compared drop function, and +24 to the handler poll at 0x2a1fd20.

- The destructor tests state +0x2f0. In state 0, the word at +0x10
  equal to zero or the signed minimum skips deallocation. Otherwise
  the pointer at +0x18 and eight times that word go to slot 0x64df4a0.
- In state 3, 0x29eaf30 receives the nested frame at +0x48. Both normal
  and unwind paths clear +0x2f2. The nested destructor tests +0x2a0.
  Its initial arm at 0x29eafc0 repeats the same capacity exclusions,
  stride, pointer offset and deallocation slot relative to the child.
- All other outer states return without a release.

The [whole-future replay](../RE-011-node115-fee-history-whole-future/README.md)
supports the interpretation as optional f64 percentiles. The Rust model
moves the allocation into the awaited calculation. Context and mode are
layout witnesses. Their precise meanings remain open. The nested poll
and cleanup are opaque, with the static-replies harness technique keeping
cleanup out of line. No credit for the child or the handler poll.

## Comparison

The chain-id build helper uses the batch 4 locked allocator and batch 6
driver with edition 2021, -O, overflow checks, 16 codegen units and ThinLTO.
The unlinked destructor has 76/86 raw equal bytes and 74/74 equal outside
three four-byte PLT32 or GOTPCREL fields, each with a distinct destination.
All 12 exception table bytes agree. No jump tables, literals or relaxations.
This leaves the eth_call and eth_estimateGas drops open among the 15
handler tables. No linked equivalence or component gate change.
