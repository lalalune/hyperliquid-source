# RE-012 / #3921 · Outcome metadata and its rows

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5138039666`. The three complete FDEs were absent from the registry.
This packet adds the Rust comparison and three fp-info-api.json entries.
All addresses are ELF VAs. No component gate changes.

## Observations

| Inferred type | FDE (end exclusive) | Bytes | Raw differences | ELF fields | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| OutcomeMeta | 0x2f16a00..0x2f16b7a | 378 | 48 | 12 | 0 |
| Outcome | 0x2f16b80..0x2f16d82 | 514 | 72 | 18 | 0 |
| Spec | 0x2f16d90..0x2f16f92 | 514 | 72 | 18 | 0 |

The registered JSON response constructor at 0x2efecb0 calls the outer
serializer at 0x2efed05. The first three keys use vectors at offsets
0, 24 and 48. Their entry functions call the following row serializers
for the first and subsequent elements. The strides come from the loop
increments in the entry functions.

| Key | Entry | Row | Stride |
| --- | --- | --- | ---: |
| outcomes | 0x2ec5b60 | 0x2f16b80 | 160 |
| questions | 0x2ec3740 | 0x2f164a0 | 112 |
| deployers | 0x2ec9150 | 0x2f16170 | 80 |

The outcome row writes outcome, name, description, sideSpecs, quoteToken,
then optional venue and deployerFeeScale. The side entry tail-calls
0x2f01c60, which calls the registered name row at 0x2f16640 twice.
A capacity sentinel at +120 omits venue. The metadata feeScale at +72
and row deployerFeeScale at +152 share an unusual omission test and the
same entry function (0x2ebfd30, tail to 0x2edf980). The latter reads
a double and emits a quoted string. For negative sign bits the test
complements the word, otherwise it sets bit 63. Equality to 1 << 63
omits only positive zero. Negative zero survives the test. The numeric
zero Rust variant changes both extents.

## Settlement response

The second increment follows the constructor at 0x2ef4da0. Its call
at 0x2ef4fbf reaches 0x2f16720. The spec entry at 0x2ebdad0 tail-jumps
at 0x2ebdb8a to 0x2f16d90. This explains a second occurrence of the
seven-field layout outside the metadata vector. The settlement stores
the spec inline at +64, details at +224 and settleFraction at +248.
It skips the question at +0 for tag 2. Otherwise the question entry
at 0x2ec9fe0 calls 0x2f16fa0, whose first entry at 0x2ec66b0 tail-jumps
to the active/settled enum at 0x2f162c0.

Deriving both seven-field serializers let LLVM alias them into one
section. The rebuild rejects such aliases. A manual Serialize impl for
the inline spec and a derived one for the vector row produce distinct
sections. Their complete 18-destination sequences agree. The two
already registered bodies below provide independent checks of the
enclosing layout and shared helpers. They have no new registry entries.

| Witness | VA | Bytes | Raw differences | ELF fields | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| Settlement | 0x2f16720 | 338 | 48 | 12 | 0 |
| LinkedQuestion | 0x2f16fa0 | 326 | 36 | 9 | 0 |

## Reproduce from repository root

```sh
d=research/work-items/RE-012-i3921-info-api-outcome-meta-115
CARGO_TARGET_DIR="$PWD/work/3921/check" cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for the environment and output. Cargo.lock pins the
offline Serde dependency graph. Release uses ThinLTO, opt-level 3 and
16 codegen units. The harness keeps dynamic entry keys and vector
growth for multiple element types visible to rustc. Only compiler
output from unlinked Rust objects enters bodies.bin. records.json
preserves the full object bytes, symbols, ordered bindings and raw
difference offsets. For every zero-filled four-byte field with addend
-4 the verifier checks PC32 literal contents, PLT32 direct destinations
or GOTPCREL syntax-error slot 0x64e0b08 (RELATIVE to 0x5c54800). It
enforces one bijection across all five functions. None uses a jump table.
No operands are placed. A changed instruction, redirected call and
same-length changed key must each fail for every body.

## Limits

These are static, relocation-qualified matches. No captured execution.
Type names are inferred. Rust decimal formatting, nested deployer values
(including the address and sub-deployer layout fixture), question storage
and helper implementations have no equivalence claim here. The
active/settled enum has no match here. The derived Rust version
produced 873 bytes against 468. A separate out-of-line numeric
writer experiment produced 380 bytes. The discriminant layout is a
model for the observed optional tag test.

As of this packet the high-VA fp-info-api shard subset has 85
registered comparisons spanning 75,522 bytes, all with exact FDE
extents. This is a lower bound on compared windows only. It includes
prior work with different comparison criteria. The component
denominator, unwind equivalence, data and integrated behavior remain
open. Next, resolve how the enum inlines the two quoted variant names
while retaining a shared numeric writer at 0x2ee1ee0.
