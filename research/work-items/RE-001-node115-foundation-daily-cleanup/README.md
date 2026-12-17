# RE-001 | Daily line stream cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local work.
Static analysis and offline Rust fixtures only.

## Ownership and failure paths

Four [accumulator](../RE-001-node115-foundation-accumulator) transfers
reach `0x4c321d0`, `0x51c3960` and `0x57e1f80`. In each 360-byte body
the stream at +72 is checked before accessing its lazy writer. Even an
unused writer reaches the open routine. The call at `0x57e1fa2` flushes
the buffer. A returned I/O error goes to `0x14c4d00` for destruction.
The optional buffer at +96 is checked against the high-bit sentinel.
Its allocation and descriptor are released before the path at +72,
the directory at +0 and the registration at +24.

If the lazy open panics, `0x57e2094` starts cleanup of the optional
buffer via `0x57d73b0`. After the two strings are released,
`0x57e20cf` calls `0x57e2b20` to unregister and release the remaining
name. The [failure test](../../../src/node115-base/tests/daily_release.rs)
puts a directory at the file path, catches the panic from final release,
then removes the obstruction. Reopening must take the original key
without evaluating the collision fallback and flush the replacement's
bytes on drop.

## Scope and comparison

[Verification](verify.py) searches every 360-byte FDE with the complete
Rust destructor and its own ELF relocation fields. Eleven qualify.
The same check follows the two direct unwind edges from each to distinct
103-byte optional buffer and 79-byte registration destructors. Other
uses of either helper are outside this scope. The [records](records.json)
preserve all 33 placements, their 341 resolved operands and local helper
gaps. Six placements already covered by report timers and storage are
rechecked. The remaining 27 total 4,878 bytes of rust-core drop glue,
3,854 equal raw and 3,762 equal outside relocation fields. No first-party
credit or full-component identity is inferred.

The accumulator rebuild still emits a 330-byte destructor. The separate
[comparison](build.sh) imports the current DailyLiner, RecordWriter and
Liner, forces inlining of Liner::flush in a temporary copy, uses two codegen
units and sets the ThinLTO instruction import limit to zero. A one-unit
probe emitted 281 bytes with the buffer cleanup out of line. Increasing
the LLVM inlining threshold to 275 gave 418 bytes with I/O error cleanup
inlined. The selected settings are reconstruction choices.

The eight local helper bodies differ in size, including a five-byte
Write::flush forwarding stub versus the target's 346-byte flush loop.
The verifier rechecks separate builds of those destinations from the
liner, registration, Rust runtime, vendor and linked drop packets.
The Rust module composition and full transitive linkage remain open.

## Offline replay

With the two pinned offline [map helper](../RE-001-node115-foundation-map-helpers)
dependency builds, run from the repository root

```bash
p=research/work-items/RE-001-node115-foundation-daily-cleanup
w=work/foundation-wave20-integrated
for i in c d; do
    bash "$p/build.sh" "$w/wn-$i" "$w/helpers-$i/release/deps"
    python3 -B "$p/verify.py" "$w/wn-$i"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline --features tokio-supervision
```

[Validation output](validation.txt) includes both comparisons and the
normal and exceptional release tests. No captured program was executed.
