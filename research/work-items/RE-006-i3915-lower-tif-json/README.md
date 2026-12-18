# RE-006 / #3915: lower-address TIF JSON writer

Component: `orderbook`. Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `f168d2846a` (initial inspection at `375aeb7a68`).
All addresses are linked ELF virtual addresses. New Rust is independently
written under MIT; no captured code executes.

## Result and scope

One previously uncovered complete FDE, `0x25da9d0..0x25daaaa` (218 bytes),
rebuilds with Rust 1.95.0. Two fresh offline locked Cargo builds produce the
same **unmodified** code section and RELAs. It agrees at 182/218 bytes raw
and 182/182 outside nine four-byte relocation fields. No operands are placed,
no instruction bytes are patched, and no twin body is substituted.

The work-list row was `no-file/unresolved` in the ownership inventory.
Its five literals, five table arms and callers identify the TIF writer:
`Alo`, `Ioc`, `Gtc`, `FrontendMarket`, `LiquidationMarket` for discriminants
0 through 4. The [L4 snapshot analysis](../RE-012-i3929-l4-snapshot-file/README.md)
independently connects the optional wrapper to the order's TIF field at
`+0x10d`. The two incoming calls are decoded from their containing FDE starts:

| Caller extent | Call site | Destination |
| --- | --- | --- |
| `0x2598f40..0x259941c` | `0x259923c` | `0x25da9d0` |
| `0x260cdc0..0x260cedb` | `0x260ce47` | `0x25da9d0` |

Only this lower-address writer is registered. Both helpers remain dependency
boundaries, with no first-party credit. This packet changes no acceptance
gate or whole-component denominator.

## Observations and relocation audit

The output is a capacity/pointer/length byte buffer at offsets 0/8/16. The
writer appends an opening quote, selects one literal, calls the JSON contents
writer, and appends a closing quote. Each quote grows the buffer only when
length equals capacity. Growth arguments are length, one additional element,
alignment one and element size one.

| RELA offset | Source meaning | Exact node destination |
| --- | --- | --- |
| `+0x29` | Five-entry compiler jump table | `.rodata 0x5f004c` |
| `+0x39` | `Alo` (3 bytes) | `.rodata 0x5f145e` |
| `+0x42` | `LiquidationMarket` (17 bytes) | `.rodata 0x5f1475` |
| `+0x50` | `Gtc` (3 bytes) | `.rodata 0x5f1464` |
| `+0x59` | `FrontendMarket` (14 bytes) | `.rodata 0x5f1467` |
| `+0x67` | `Ioc` (3 bytes) | `.rodata 0x5f1461` |
| `+0x74` | `ob_tif_escape` model boundary | FDE `0x25bf330..0x25bf558` |
| `+0xad`, `+0xd0` | `ob_tif_reserve` model boundary | FDE `0x231e050..0x231e0de` |

Every source text RELA has addend -4 and an untouched zero displacement.
The literal contents must equal both the compiler objects and target bytes.
The table is not an unchecked data mask: all five compiler PC32 entries must
reference this same compiled function at offsets `0x36,0x64,0x4d,0x56,0x3f`.
The target's five signed relative entries must reach those same instruction
boundaries inside its FDE. Source table offsets, addends and target values
are retained in `records.json`.

The escape callee is the serde_json 1.0.154 helper identified by
[JSON string writers](../RE-002-node115-json-string-writers-link/README.md).
The growth callee is the rust-alloc reserve routine identified by
[sort and alloc linkage](../RE-002-node115-sort-reverse-link/README.md).
The verifier independently pins their entire FDE lengths and target hashes;
it does not inherit placed code or operand credit from those packets.
`lib.rs` supplies functional independent models for these two boundaries.
It does not claim their code is identical to those helper FDEs.

## Reproduction and tests

From the repository root:

```sh
python3 research/work-items/RE-006-i3915-lower-tif-json/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-006-i3915-lower-tif-json/Cargo.toml --target-dir work/orderbook-3915-a/tests
(cd research/work-items/RE-006-i3915-lower-tif-json && sha256sum -c MANIFEST.sha256)
```

The verifier uses Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7, static
ELF/FDE parsing, and rustc 1.95.0 (`59807616e`). Build flags are release
optimization, overflow checks, one codegen unit, PIE relocations and v0
symbol names. `Cargo.lock` contains only this dependency-free model crate.
The registry is checked for any intersecting interval before and after the
comparison, permitting only this packet's exact own registration on replay.

The 53 negative controls cover shortened extents, a changed instruction,
missing RELA, each source symbol and each target binding, placed operands,
every source/target jump-table entry, each source/target literal and both
incoming calls. Alternative valid helper FDEs are rejected too.
`records.json` retains every raw byte difference and actual relocation row.
`target.asm` preserves the full target disassembly. `offline.log` records
actual build, audit and Rust test output.

The three Rust tests exercise all five variants over 2,805 capacity/prefix
cases, concatenation, and helper escaping. Expected TIF spellings and tag
order come from the target literal/table audit. The helper control-character
test is a model test, not a differential native test.

## Limits and next step

This establishes the selected writer body and its relocation relationships.
It does not establish exact allocator/JSON helper behavior, exception
metadata equivalence, invalid enum behavior, source type names or integrated
node identity. A valid discriminant in 0..4 and a valid exclusive output
buffer are preconditions. The optional writer at `0x260cdc0` has a separate
null case and remains outside this comparison. Core matching and order
evaluation, residual ownership, whole-component data/vtables and the identity
gate remain open. Next, inspect the optional writer's null arm and external
calls before considering a separate full-FDE comparison.
