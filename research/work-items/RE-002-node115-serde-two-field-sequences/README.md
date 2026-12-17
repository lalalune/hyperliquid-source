# RE-002 · Serde sequence visitors for two-field records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

Six JSON sequence visitors in the [same-extent census](../RE-002-i3929-harness-same-extent-census/)
had one differing literal each. In each case the old wrapper encoded
a four-byte struct name. These independently authored Rust probes
use the type and field names from the node. Rust 1.95.0 with ThinLTO
and v0 symbols emits the correct name lengths in complete
`serde_core::de` Vec visitors. The six prior candidate comparisons
remain in [comparison.json](comparison.json) and each earlier row
is retained under the same ID. All start addresses are hexadecimal.

| Element and fields | Starts | HSE indices | FDE sizes | Raw each | Equal outside RELA |
| --- | --- | --- | --- | --- | --- |
| CWithdrawal, user and wei | 2680af0, 38a5ba0 | 1046, 1466 | 382 | 350, 352 | 350 |
| SubBuilder, b and s | 2684070, 38ac6b0 | 1047, 1469 | 382 | 350, 352 | 350 |
| L1ToEvmNativeTokenTransfer, wei and user | 2688710, 389cf20 | 1048, 1462 | 411 | 379, 381 | 379 |

The count increases from 2,158 to 2,164 raw out of 2,350 bytes.
All 2,158 outside fields agree. All 48 displacements remain unresolved,
with their original compiler zeros. Six zeros in native displacements
also occur in the compiler output. No placement, masking for raw
counts or full-function exact credit.

## Identifying the specializations

Each visitor has an independent caller at operand 194 and its own
key table and struct name. Each table was checked against the two
R_X86_64_64 references on the compiler side and two RELATIVE slots
on the node side. The `StrRead` lookahead and growth functions
agree with the rebuild outside fields. Both shared deallocations
route to jemalloc, and the unwind transfer resolves to the dynamic
import. The target guided selection. Each source qualifies at exactly
its two stated starts. Scores over all equal-size candidates preserve
the raw agreement and the number of differences outside fields.

The CWithdrawal and SubBuilder layouts use the two-field projections
in [JSON readers](../RE-002-node115-elf-json-struct-readers/) and
[operations](../RE-002-node115-deps-wave-operations/), with the
published primitive-types codec. The prior JSON reader evidence
and [trading-state census](../RE-010-alt-trading-state-json-decoders/)
verify both copies at their actual lengths. The fresh probes agree
with the entire first reader in each pair outside fields.

The third pair illustrates why identical visitor bytes alone are
insufficient. Both the primitive-types and Alloy transfer probes
emit the same 411-byte visitor, relocation coordinates, name and keys.
The primitive-types reader is 2,698 bytes. The first node reader
at 0x1f64de0 is 2,422 bytes. It agrees at 2,221 raw bytes and all
non-field positions with Alloy. Its amount calls at operands
521 and 1382 are `ruint::Uint<256,4>` in the compiler output and
both target 0x29ff420. The `FixedBytes<20>` calls at 1486 and 1568
both target 0x298d2f0. The latter function still has a separate
unresolved comparison. The shared tag and field names corroborate
the [EVM record](../RE-011-alt-evm-decoders/). We keep the wrong
primitive-types reader as a negative control.

All three second readers differ in length. The verifier retains
the unequal extents and checks the complete diagnostics, including
missing and duplicate formats, and the key references in each.
The second Alloy reader at 0x40cbd40 has 2,487 bytes. Its two
amount references agree at 0x43c5390 and both address references
agree at 0x3d41ee0. No child, data, caller, inferred first-party
payload or version-identity credit. The Alloy harness uses the
original allocator ABI shim. It does not establish allocator code
equivalence.

## Replay

```sh
p=research/work-items/RE-002-node115-serde-two-field-sequences
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
```

The [log](offline.log) covers two isolated pairs of rebuilds.
The [primitive harness](../RE-002-i3929-serde-prim-vendor-wave1/)
uses cached locked dependencies with the unbounded-depth feature
enabled and separate cached jemalloc archives via JEMALLOC_OVERRIDE.
The command above instead rebuilds that allocator when the variable
is unset. The [Alloy harness](../RE-002-node115-deps-wave-alloy-serde/)
uses the vendored crates and a fresh Cargo home. The script copies
the inputs, changes only the scratch harnesses, compiles with
linking suppressed, then verifies both sets. Neither probe nor
captured binary executes.
