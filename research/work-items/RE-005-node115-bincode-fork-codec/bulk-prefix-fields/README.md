# RE-005 | Which readers precede the bulk copy?

Serialization fork, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 064e946b7a7744a0a587e444daafc76bbf6e30c2.

## Evidence

Change types: non-ui
Proof of change: The base fork cannot decode bulk::Record (E0599).
src/bincode-fork/src/de.rs now reads both fields on the caller's decoder,
then the fixed payload. Using u64 for either field would report 2 or 3
instead of 5 for corrupt prefixes.
Runtime logs: before.log, after.log, static.log with complete focused FDEs.
Test results: 26/26 per profile. 100 malformed cases cover both markers,
lengths 1 through 10 and five preceding field shapes including absence.
Compare cursor, charge and diagnostics with the independent bulk decoder
and explicit branch expectations. Additional controls cover second charge
overflow versus limit excess and a full-width success with trailing data.

ELF VA 0x5968840..0x5968980 calls 0x5821340 at 0x5968872 and 0x596888a.
Both reject tags other than 18 through 0x59688d1 before 0x59688a2
calls 0x58214b0. Success stores the words at +0x808 and +0x810 in order.
0x5821358 commits +8 before limit comparison unless overflow.
At most eight bytes selects the helper via 0x64e7f80, consuming one
present marker at 0x5822729. Longer inputs advance only on success.
static.sh resolves both tables for 251..254 and the two GOT entries.
254 and default 255 reach 0x5822700 with (5,4) and (5,12) respectively,
writing tag 3 plus two diagnostic bytes. Mapping 5 to usize follows the
fork's IntegerType table. Next check typed attachment row accounting.

## Reproduce

From repository root, use the Linux x86-64 tools in static.log.
To reproduce before.log, add only tests/bulk_prefix.rs to the base crate
and append --test bulk_prefix to the debug command. Paths redacted in Cargo logs.

```sh
bash research/work-items/RE-005-node115-bincode-fork-codec/bulk-prefix-fields/static.sh
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --release
```

Only reconstructed Rust executed. Standard little-endian varint slice behavior
is in scope. Other configurations, original source type names, allocator and
unwind behavior, native ABI and compiled equivalence remain unverified.
No masks, window registration or gate requested.
