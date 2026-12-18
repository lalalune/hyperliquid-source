# RE-001 · Result drop dispatch across two sentinel words

Foundation #3906, rust-core. Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [order-book study](../../../RE-006-node115-orderbook-fde-rebuild/README.md)
identified 0x2c84e80 as an out-of-line result drop. We selected five
unregistered whole FDEs with the same first-word dispatch. All 14
observed direct calls pass addresses on the stack. These observations
do not identify a particular application operation.

## Control flow

Let H be 2^63 and x the first word, interpreted unsigned. The first
comparison and CMOVA compute max(x,H). Doubling this value modulo 2^64
produces zero exactly for x <= H. JE skips over the return at +28 and
lands at +29 in that case. Larger values return immediately.

At +29 the code reconstructs H by incrementing H-1. JNE at +45 transfers
to the child drop for x < H. For x == H the second word at +8 determines
whether to deallocate the pointer at +16. Level 2 uses JS and JE to
skip negative and zero capacities. Level 3 uses JLE. All of these skips
return at +28. A positive capacity is passed unchanged with zero flags.

| Wrappers | Length each | Child | Child length | Direct sites |
| --- | ---: | --- | ---: | ---: |
| 0x2c84e80, 0x2c8f540 | 74 | 0x2c85af0 | 584 | 2 + 2 |
| 0x5622650, 0x562a810 | 74 | 0x5622a70 | 660 | 4 + 4 |
| 0x59466d0 | 72 | 0x5946950 | 660 | 2 |

The first child is registered in the [wave 11 packet](../../../RE-012-i3927-node-runtime-first-party-logic-wave11/).
The other two are in the [row and map packet](../../../RE-001-node115-p08-l1map-drops/README.md).
Each linked target is checked against the FDE boundary and the registered
target hash. The other edge goes through the unique RELATIVE slot
0x64df4a0 with addend 0x635de30.

## What the builds establish

The [Rust probe](probe.rs) reuses the sibling sized allocator and adapts
the prior 632-byte row and queue/tree models. A result with a string or
two empty failure variants is carried by an outer enum. One empty outer
variant produces 55 bytes. Two and three produce identical 74-byte
wrappers. A potentially unwinding row also leaves the level 2 wrapper
unchanged. We selected the inline threshold experimentally to keep
the child separate. The original variant count, field names, compiler
settings and the exact child type are unresolved.

The compiler PLT32 at +47 names the emitted Child destructor. Its
unlinked section measures 1231, 212 or 193 bytes in these builds. These
child sections differ from the linked child extents and get no credit.
The verifier checks the original wrapper edges independently of masking.
It makes no claim of predicting the child's address or reproducing the
callee in this build.

Two unplaced sections occupy 146 bytes. Across 368 positions, 337
match raw including nine coincident field bytes. All 328 non-field
positions agree. Five relocation-qualified only, zero raw-equal or
unmatched in the selected five. Each section retains zeroes at its
PLT32 and GOTPCREL fields, both with addend -4. A low-bit flip at
each byte fails comparison outside the fields. All 40 masked changes
fail destination checking. No captured code runs or gate changes.

## Replay

From the repository root with the indexed artifact, Capstone 5.0.7
and rustc 1.95.0 with the Linux x86-64 standard library installed, run

```sh
p=$b
python3 "\$p/verify.py" > /tmp/result-sentinels-115.log
cmp "\$p/offline.log" /tmp/result-sentinels-115.log
python3 -m unittest discover -s tests -p test_foundation_result_sentinels_115.py
python3 tools/byte_window_overlaps.py
```

The default mode checks all outputs. Use --emit to regenerate the
archive, evidence, shard and pins.
