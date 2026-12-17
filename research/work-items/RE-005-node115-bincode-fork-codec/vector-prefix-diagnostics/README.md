# RE-005 | Which reader supplies vector lengths?

Serialization, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399. Static input only.

## Evidence

Change types: non-ui
Proof of change: Both base failures in before.log report expected field 5.
At unrebased ELF VAs 0x5821b26 and 0x5824591 direct calls select 0x5821250,
distinct from 0x5821340. Non-18 results branch to 0x5821c0a and 0x58245d2
which preserve bytes 1 and 2. The successful counts feed a byte charge
and a checked multiply by 400 respectively. See static.log for caller
slices, FDE extents and complete reader and constructor disassembly.
The relative tables in .rodata (VA equals file offset here) route FE
to 0x5821305 or 0x58226cc. FF takes the above-range branches. With
at most eight bytes the helper through 0x64e6c38 consumes the marker
and sets expected 3. Longer input preserves it and sets 2. Both pass
found 4/12 through slot 0x64e7f78 to the tag-3 constructor.

Test results: 18/18 debug and release after changing src/bincode-fork/src/de.rs
to read u64 then convert for both vector paths. Scalar usize stays separate.
The two marker tests cover 40 cases across both calls. Additional controls
cover a nonminimal count, record budget refusal and limit before marker.
Runtime logs: before.log, after.log and static.log, with workspace paths redacted
in Cargo logs. No captured code executed.

## Reproduce

From repository root with the tool versions in static.log and existing Cargo.lock,
run the following. For before.log use only the new tests/vector_prefix.rs
on the base checkout and run the first Cargo command.

```sh
bash research/work-items/RE-005-node115-bincode-fork-codec/vector-prefix-diagnostics/static.sh
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --test vector_prefix
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
cargo test --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml
```

The shared vector implementation generalizes the observed count rule.
The 400-byte test type models stride only. No inferred element schema,
map/set claim, non-slice validation, build identity, masks, window registration
or gate request. Next check truncated ordinary Vec<u8> against the blob branch.
