# Freeze writer and timed block result (#3927, #115)

The [lock experiment](../RE-012-node115-node-runtime-profiled-locks-wave34/)
uses a 168-byte stand-in for the result of applying a request. That size
cannot hold the observed stores. The successful timed return writes 249
contiguous bytes. The existing [ABCI Rust model](../RE-009-node115-apply-block/)
allocates 256 bytes including alignment padding.

## Observed instructions

Offsets are relative to each function's start in Linux x86-64 node #115.
The verifier checks the pinned capture as data.

1. At 0x4fcb590 +0x1f8 the writer points RDI at rsp+0xb0, then calls
   0x56186c0 at +0x205. Afterward it copies 24 bytes from rsp+0xc8
   and rsp+0xd8 into the local at rsp+0x20. That is result offset +0x18.
2. The adapter saves RDI in RBX at +9, passes RBX as RDI at +0x4d,
   calls 0x5a06600 at +0x50 and returns RBX in RAX at +0x62.
3. The engine saves RDI at rsp+0x210 and reloads it into RAX at +0x1259.
   The 18 stores before the epilogue write each byte from +0 through
   +0xf8 exactly once. The last instruction stores BL at +0xf8.
4. The writer's cleanup at +0x888 passes the local at rsp+0x20 to
   0x4f2fd70. Both deallocation paths scale by 56. The nested cleanup
   at 0x5b4dae0 also steps through 56-byte rows, reads fields at +0x20,
   +0x28 and +0x30 and advances the inner item pointer by 64 bytes.

## Inferred Rust layout

The compile-only check uses the existing harness declarations for
Applied, Saved, Ended, Receipt and the reply types. It verifies offsets
0, 24, 48, 120 and 248, an eight-byte alignment and size 256. The last
seven bytes are inferred padding. The retained vector fits the reply
bundles (56-byte rows with a vector at +32, 64-byte outcomes). The
360-byte receipt rows belong to the first vector, which is dropped.

This cross-check covers the specified return block and cleanup
instructions. It does not establish all paths, original type names or
the equivalence of the 2,261-byte lock experiment to the 2,248-byte
writer. The old candidate and its zero byte credit are unchanged.

## Reproduce

With the pinned capture, Python test dependencies and Rust 1.95.0
for x86_64-unknown-linux-gnu, run from the repository root

```sh
python3 -B research/work-items/RE-012-i3927-freeze-return-115/verify.py --layout
python3 -B tools/run_tests.py tests --only tests/test_node_runtime_freeze_return_115.py
```

Omit --layout for the static checks alone. Rust emits metadata in a
temporary directory. No application or captured code runs.
