# Applies a change of the reference oracle settings

- Component: risk (`0x42096d0`); dependencies: none. Part of #3912 and #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- No gate is requested.

**Result.** 1 complete function of the node (896 bytes, 865 equal without masking) equal functions that unmodified rustc 1.95.0 emits for the independent source in `harness`. All bytes outside the relocation fields are equal.

| Node function | Component | Bytes | Equal without masking | Fields | Compiled function |
| --- | --- | ---: | ---: | ---: | --- |
| `0x42096d0` | risk | 896 | 865 | 8 | `app::apply_changes` |

Builds: `main` is `harness/Cargo.toml`, package `app`, 16 units, opt-level 3, thin LTO, overflow checks, no further flags.

The arm `C` of the vote-global executor `0x28cd7a0` calls `0x42096d0` for the settings at `+0x1a0` of the first clearinghouse, with the output of `0x46c83b0` and a map that it has collected from the vote.

The settings are a map from a 16-byte key to a change record, and at `+0x20` a common setting (interval, weight, mode, two flags). First every field that is present in the given change replaces the field of the common setting. Then the given map is consumed: an empty change removes the entry of its key (`0x3ce49a0`), any other change replaces it (`0x3cdf1a0`).

Owner: risk, by rule R1 of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md). The record of 40 bytes that the function reads and stores is the `ReferenceOracleConfigChange` that `0x4209210` (risk) writes: `n` at `+0x00`, `r` at `+0x10`, `k` at `+0x20`, `c` at `+0x21` and `m` at `+0x22`, with the same empty values. The names interval, weight and mode are descriptions of mine for `n`, `r` and `m`.

What decided the match:

- The test for an empty change works on a copy of the record (`let change = *self`). With a test through the reference, the record stays in memory and the body has 800 bytes.
- The order of the test is mode, interval, weight, `k`, `c`; other orders give other bytes.
- The branch calls the removal and the insertion directly. When a helper returns an optional record, the argument of the insertion gets a stack slot of its own (25 of 197 instructions differ).

- `into_iter` tests the small form first. With the large form first, 73 bytes of the caller differ (register choice at `+0x7b`).

The insertion and the removal are the real ones of the map in `harness/base/src/lib.rs`, which is the `l1_map.rs` of
RE-001-node115-foundation-l1map-insert-wave4 without its tests and with an owning iterator. With 16 units they are compiled in
another unit than the caller, and both equal the node functions that the caller calls. That fixes the order of the keys: the
tag byte first, then the number at `+8`, then the byte at `+1`, as a derived order of `enum Key { Short(u8), Long(u64, u8) }`
compares. The variant names are mine.

Build devices, not claims about the node: a second user of the map iterator (`walk`) and the anchors that reach the functions through pointers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced symbols: 4 equal body; 1 different body; 1 not compiled by this harness; 1 static or table. "Equal body" means that the harness compiles the callee too and that it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<base::L1Map<app::Key, app::ReferenceOracleConfigChange>>::insert_direct` | `0x3cdf1a0` | foundation: base l1_map L1Map::insert_direct | equal body (1286 bytes) |
| `<base::L1Map<app::Key, app::ReferenceOracleConfigChange>>::remove` | `0x3ce49a0` | foundation: L1Map::remove for an L1Map row layout | equal body (699 bytes) |
| `drop_in_place::<base::L1MapIntoIter<app::Key, app::ReferenceOracleConfigChange>>` | `0x4231fb0` | foundation: drop glue of the owning iterator | equal body (90 bytes) |
| `core::panicking::panic_in_cleanup` | `0x1680cab` | foundation: rustc 1.95.0 core | equal body |
| `<alloc::collections::btree::map::IntoIter<app::Key, app::ReferenceOracleConfigChange>>::dying_next` | `0x3910260` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | different body: 958 bytes built, 938 in the node |
| `_Unwind_Resume` | `0x63f0a50` | nothing | static or table |
| `_rjem_sdallocx` | `0x635de30` | foundation: tikv-jemalloc-sys | not compiled by this harness |

The open operand is `dying_next`: the node function is that library function for nodes of 0x278 and 0x2d8 bytes, as this map
has them, but the copy that the harness compiles differs in its block layout.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes. Field meanings rest on the callers and on the serializers named above, not on names in the node.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-010-node115-vote-reference-oracle-changes/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.
