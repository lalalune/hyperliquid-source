# RE-007 #3916 · Raw margin tier field wrappers

Linux x86-64 Node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `risk`, base `c6f70f7c80`. Static ELF virtual addresses.

## Evidence

- Change types: non-ui
- Proof of change: The [historical bracket](../RE-001-node115-fde-residual-ledger/residual.tsv)
  at `0x535fa30..0x535fbb2` builds a serde Content struct. One 386-byte
  FDE compared, 329 raw-equal bytes and 326/326 equal outside the 15
  checked RELA fields. One relocation-qualified body, zero raw-equal
  bodies, zero unmatched bodies registered here.
- Test results: Two identical clean builds, 29 negative controls rejected,
  two layout and JSON tests passed. No target execution.
- Runtime logs: [offline.log](offline.log) includes both full byte strings.
  [records.json](records.json) lists differing offsets and exact bindings.

Run from repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
GNU c++filt and Rust 1.95.0.

```sh
d=research/work-items/RE-007-i3916-risk-raw-tier-content
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
sha256sum -c "$d/MANIFEST.sha256"
python3 tools/byte_window_overlaps.py
```

The packet uses vendored serde 1.0.229 and serde_json 1.0.154.
The probe's tagged envelope selects the private Content serializer.
Its outer names have no attribution. Release compilation uses the existing
margin-table jemalloc ABI shim, opt-level 3, 16 CGUs, ThinLTO, overflow
checks, v0 symbols, saved objects, and LLVM inline threshold 125.
`-Clinker=true` stops at compiler objects without a runnable release binary.
Tests use the normal allocator. `--write` refreshes the object section
and comparison. No captured operands enter the source.

## Observations

Call `0x4fe9981` reaches the FDE. It allocates 160 bytes, sets a two-entry
capacity, writes the 13-byte RawMarginTier name and invokes two field
serializers. Both normal and exceptional disposal walk 80-byte entries,
dropping Content at +16. The normal success path sets tag 0x1a.
The field helpers identify the extra layers invisible in the
[MessagePack comparison](../RE-007-i3916-risk-raw-tier-rmp/README.md).

| Field | Target field serializer | Evidence inside callee |
| --- | --- | --- |
| lowerBound | 0x4ff0d60 | Qword load at 0x4ff0d74. LEA at 0x4ff0dbc selects Unvalidated. |
| maxLeverage | 0x4ff09d0 | Byte load at 0x4ff09e5. LEAs at 0x4ff0a2a then 0x4ff0a7e select MaxLeverage then Unvalidated. |

The model uses `Unvalidated<u64>` and `Unvalidated<MaxLeverage>`.
The nonzero constraint follows the [registration decoder](../RE-007-node115-margin-table-registration/README.md).
A scratch probe with no outer wrappers also produced 386 bytes but
inlined the first field and failed instruction and relocation comparison.

## Relocation checks and gaps

Only four-byte fields with addend −4 and zero unlinked operands are
excluded. Three PC32 references equal complete literal sections. Direct
calls require the precise source symbol and target FDE, including both
drop paths. The PLT transfer at +376 is verified through the GOT jump
and JUMP_SLOT symbol for _Unwind_Resume. Each GOTPCREL call resolves to
a checked .got RELATIVE slot and FDE. Swapping the two equally sized
compiled field symbols fails even with every instruction byte unchanged.

This is a body and destination comparison. Field helpers compile to 241
bytes each versus 287 and 506 in the target. Content and struct drops
compile to 507 and 94 versus 1005 and 192. They receive no credit.
Allocator internals, CFI, LSDA, runtime type ownership and whole-component
identity remain open. Next compare the field helper bodies with the
newtype serializers inlined.
