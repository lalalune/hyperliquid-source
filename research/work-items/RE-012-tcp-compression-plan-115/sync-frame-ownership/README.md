# RE-012 #3911 Synchronous TCP frame ownership

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e31c2430ad7971d40530339c08c849d07e495c0e. Independent Rust in
src/net-utils/src/tcp.rs. Existing lockfile and dependencies.

## Reproduce at repository root

Use Rust 1.95.0, Python 3, GNU readelf and Capstone (versions in logs).
With a populated Cargo cache the entire replay is offline. To populate
the initially missing futures-util index and locked packages I used
`cargo +1.95.0 fetch --locked --manifest-path src/net-utils/Cargo.toml --target x86_64-unknown-linux-gnu`.

```sh
d=research/work-items/RE-012-tcp-compression-plan-115/sync-frame-ownership
python3 "$d/static.py"
python3 "$d/../resize-ownership/replay.py"
bash "$d/check.sh"
bash "$d/control.sh"
make verify catalogue-check
```

## Static observations

static.log retains bounded Capstone output from the full listener poll
FDE 0x2b7a290..0x2b7b523 (ELF VA minus 4096 for file offsets).
At 0x2b7a2ce r12/r13 take the original pointer/count. The bypass at
0x2b7a349 reaches 0x2b7a4b2, sets the high-bit capacity sentinel,
clears the marker and jumps to 0x2b7a6a9 retaining that pair. The
positive-capacity cleanup skips the sentinel. This supports borrowing
on raw frames. The compressed predecessor sets marker one and reloads
the resized owner (see sibling resize-ownership). Both arms store
the selected triple before the high-word test. Success allocates
length + 5 via 0x64df480, stores swapped length and marker, skips
empty copies, and calls memcpy via 0x64df508 with payload destination
at +5. Both slots checked. Four changed operands rejected.

## Comparison and limits

Before, encode_frame cloned raw data and kept full codec allocation
until the wire copy. before.log shows the new tests on base. Now the
synchronous adapter consumes the existing sender plan, borrows raw
input, and shrinks successful compressed output through finish_buffer.
The codec already writes its own prefix, so the reported block count
excludes four bytes. Conversion via boxed slice preserves exact logical
capacity. Native allocation failure and unwind are outside this adapter.
The successful bounded codec makes the outer wire limit the remaining
finish error. The existing u32 input guard remains. No timing sink,
async behavior or standalone codec policy changed.

tests.log retains command results and warnings with build noise removed.
Five tests per profile passed, including both dictionary sizes, raw
exemptions, empty body, header bytes and round trips. async-tcp checks.
control.log shows two failures restoring the raw copy and unshrunk
allocation in an isolated source copy (1151 capacity vs 19 selected).
No sockets, target execution, binary identity, masks, registry or
gate claim. Next resolve the lifetime of the selected compressed body
across pending writes and cancellation.
