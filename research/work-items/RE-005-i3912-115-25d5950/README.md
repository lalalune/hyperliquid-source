# RE-005 · #3912 · owned vote text at 0x25d5950

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static ELF virtual addresses.
The RE-010-node115-action-wire-binary-inventory undecided row lists
0x28cd7a0 as caller. No matching start in the base byte catalogue.
This packet tests which fields reach the helper and what it returns.

## Observations

[offline.log](offline.log) records the digest, .eh_frame_hdr row 23666's
FDE at 0x11220e8 covering [0x25d5950,0x25d5ba7), the selected caller paths,
raw instructions, Rust builds and control results. The dispatcher takes
the word at RSI and indexes 0x5fc024 by word minus 20 for these three
words. Each call passes a 24-byte input in memory and a separate output.
On tag 0x1a2 the caller moves output +8..+32 to another call through
0x64e6ae8 (0x421e630). Only after this second success does it store a value.

| Vote word | Input offset | Call VA | Second call VA | Exchange store |
|---|---|---|---|---|
|116|+8 when present|0x28d107b|0x28d10cd|+0x10c8|
|116|+0x20 when present|0x28cdb18|0x28cdb67|+0x10d0|
|117|+8|0x28d0c71|0x28d0cbc|+0x3e20|
|118|+8|0x28cf1fa|0x28cf249|+0xd60|

Word 116 tests the first word of each triple against the signed minimum
(negation overflow for the first). Both paths can run in sequence via
0x28d1105. The wire names in src/action-wire/src/user/nested/global.rs
are aaa (two optional strings g and v), bbb and ccc (one t each).
The table preserves physical offsets without assuming the optional fields'
source order fixes their layout.

At 0x25d596e lengths through 100 enter the decimal parser at 0x43099f0.
Larger lengths yield 0x158. A parse error reaches 0x25d5a94 and then
success at 0x25d5a99. For parsed decimals the conversion at 0x5c44b40
has an eager 0xaf error. A missing value copies that error, tests its tag
at 0x25d5b42 and releases it on the same path. With a value, the spare
error is released before comparing zero against the double at 0x25d59f8.
JBE accepts equality (including negative zero), positive and unordered
comparisons. A strictly negative value yields 0x154. No claim that the
converter can produce NaN. Success moves the original triple unchanged.
Refusal and unwind conditionally free the buffer when capacity is nonzero.

## Inference and prior work

This is an owned String precheck for global votes. The two-stage behavior
explains why src/exchange/src/global_actions.rs can model ccc as one
fallible conversion even though this first stage passes malformed text.
Action-wire is a proposed allocation based on these inputs and the registered
downstream parser, pending owner review. RE-010-node115-vote-global-check-number
matches a different borrowed helper at 0x41d5960. Its MIT error/decimal
stand-ins (hash checked before compilation) and validation expression are
reused here. RE-010-i3912-vote-global-parse-number documents 0x421e630.
The decimal stand-in cannot supply negative values. Only objects are built.
The allocator declarations model jemalloc call shapes and are never linked.

## Evidence

From repo root with rustc 1.95.0 and the Linux x86-64 std target installed,
Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-005-i3912-115-25d5950
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
```

The one-CGU baseline retains validate as a call (176 bytes). With 16 CGUs
the full check is 600 bytes versus 599. Earlier scratch probes with a
private validator gave 608 bytes and an inline test gave 616. An initial
baseline expectation of 544 from a different source and an off-by-one
instruction index in the comparator failed and were corrected against the
emitted objects.

**Extent mismatch.** No aligned byte comparison, padding or coverage credit.
Each body decodes to 114 instructions. The target hoists the data load to
+0x12. Rust loads it at +0x40 on the short path and directly into RDI at
+0x2f on refusal. The comparator verifies both forms, removes one load
per side, represents the refusal load as the data argument, and maps
R14/R15 by owner/data role outside saves and restores. It compares internal
jumps by resulting instruction index, including entry to the short path.
Calls compare by size and order with seven checked object relocation
roles and target destinations. The remaining 113 operations agree under
these rules. Three mutations exercise the length limit, sign branch and
parser relocation. This is structural evidence only. No linked helper,
allocator, unwind equivalence, runtime, sibling, gate or whole-ELF claim.
Next isolate pointer hoisting across the inlined validator and String drop.
