# RE-005 | Short byte vectors on slice readers

Serialization, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d8ce0b4c751bc673bdaa4c30758d6b829a297967.

## Evidence

Change types: non-ui
Proof of change: Two base failures returned UnexpectedEnd on short payloads.
In static.log, unrebased ELF VA 0x5821b26 calls the u64 reader within
FDE [0x5821aa0,0x5821f27). After prefix success, carry at 0x5821b53
skips the charge store. Excess at 0x5821b62 retains it. Both return tag 2.
Borrow at 0x5821b69 selects tag 1 (InvalidBytesLength per parent packet)
and exits through 0x5821c2b before payload access. Equality succeeds.
Zero bypasses the allocation call. The relocation at 0x64df508 identifies
memcpy at 0x5821d9a. Only then are pointer and remainder updated for
the next reader at 0x5821db4.

Test results: 21/21 debug and 21/21 release. Checks include oversized and
nonminimal lengths, exact fit, trailing bytes, charge overflow, short input
with exact budget and invalid bool as a same-width negative control.
Runtime logs: before.log, after.log (project path redacted), static.log.
Only reconstructed Rust ran.

## Reproduce

From root with static.log versions and locked dependencies. For the base run
copy only tests/byte_vector_slice.rs into the base crate and run the first test command.

```sh
bash research/work-items/RE-005-node115-bincode-fork-codec/byte-vector-slice/static.sh
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --test byte_vector_slice
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
cargo test --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml
```

## Limits

Mapping the owned blob to ordinary Vec<u8> is inferred from its stride,
allocation and copy. The source type name is unknown. src/bincode-fork/src/de.rs
selects this path through u8's Decode implementation for known-length readers.
Unknown-length streams retain incremental reads. Cursor checks model internal
state, since the enclosing error does not expose a cursor. No allocator closure,
compiled comparison, normalization, window or gate request. Next trace fixed
byte arrays to distinguish bulk reads from per-element reads.
