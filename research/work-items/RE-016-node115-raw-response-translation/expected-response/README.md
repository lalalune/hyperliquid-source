# RE-011 #3922 · Forwarded response expectation

EVM JSON-RPC, raw response translation. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 64d856c7ee57f1ab192c81afb1ece5bf421c17a9. Static analysis only.

## Observations

At ELF VA 0x1707672 the response poll prepares a pointer to 0x640c130
in rdx, then calls 0x17006b0. For example the sequence arm stores tag
10 at 0x1700939 and jumps to 0x17008c7. The indirect call at 0x17008ca
resolves through 0x64e0900 to 0x5c54bd0. That helper saves rsi and rdx
as a pair, passes its address as the second formatting argument with
0x5c57950 as code pointer and selects the invalid-type template at
0x44f07a. The second formatter dispatches through +24, relocated at
0x640c148 to 0x174c770. This method passes 22 bytes from 0x480799
to the sink through another +24 slot. The immutable bytes establish
the expectation even though the ultimate sink varies.

The Display types in src/node115-raw-response-translation/expected.rs
model these two operations independently. The trait names are inferred.
Previously collection stopped at BeforeTypeError with no reconstruction
of this expectation. The public RPC error mapping stays unchanged.
Neither helper establishes the original source type or a unique owner
for generic formatting code.

## Reproduce

From the repository root with work/ available, set
p=research/work-items/RE-016-node115-raw-response-translation/expected-response
and run the following offline.

```sh
bash "$p/replay.sh" >work/replay-expected.log
diff -u "$p/offline.log" work/replay-expected.log
cargo test --offline --locked --manifest-path src/node115-raw-response-translation/Cargo.toml
```

Only the independent Rust probe executes. No new dependencies. The
script records tool versions, raw bytes, FDE hashes, selected caller
instructions, relocations and symbol sizes. Both builds use rustc -O.
The unlinked object preserves the erased dispatcher. The standalone
visitor was 21 bytes with a GOT call to Formatter::write_str. Fat LTO
inlines that call in the linked probe, which can fold the dispatcher.
Consequently these are separate comparisons, not one linked image.

## Comparison limits

The proposed windows are the 16-byte dispatcher at 0x5c57950
and the 25-byte visitor at 0x174c770. The latter has one RIP-relative
disp32 at offsets [14,18). Resolve both literal addresses and compare
all 22 bytes before recomputing that displacement in target coordinates.
No other bytes are normalized. A shifted literal and a bit flip at every
resolved code byte must fail. The harness also checks error propagation
and an unrelated expectation. No full gate or registry change requested.
The unexpected-value formatter, sink resolution, complete diagnostic,
other call sites and whole ELF remain open. Next trace 0x5c55110
for the sequence and null arms.

Two builds gave 16/16 raw and 21/25 raw respectively, 25/25 after
displacement resolution and 22/22 literal bytes. All 41 single-byte
mutations and the shifted data control were rejected per build.
The initial section reader rejected the probe address as ambiguous.
The replay uses file-backed PT_LOAD ranges for the linked probe only.
All 28 locked offline crate tests passed. No live source pins found.
