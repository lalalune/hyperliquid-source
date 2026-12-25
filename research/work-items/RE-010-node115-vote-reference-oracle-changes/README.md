# Applies a change of the reference oracle settings

- Component: risk (`0x42096d0`); dependencies: none. Part of #3912.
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

Build devices, not claims about the node: a second user of the map iterator (`walk`); the anchors that reach the functions through pointers; stand-in bodies for the insertion and removal of the map. The type of the key is only a layout.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced symbols: 3 different body; 2 equal body; 1 not compiled by this harness; 1 static or table. "Equal body" means that the harness compiles the callee too and that it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<base::L1Map<[u64; 2: usize], app::ReferenceOracleConfigChange>>::insert` | `0x3cdf1a0` | foundation: base l1_map L1Map::insert_direct (direct-match form, stand-in types) (0x3cdf1a0) | different body: 547 bytes built, 1286 in the node |
| `<base::L1Map<[u64; 2: usize], app::ReferenceOracleConfigChange>>::remove` | `0x3ce49a0` | foundation: foundation L1Map::remove for an L1Map row layout [stand-in types] (0x3ce49a0) | different body: 277 bytes built, 699 in the node |
| `<alloc::collections::btree::map::IntoIter<[u64; 2: usize], app::ReferenceOracleConfigChange>>::dying_next` | `0x3910260` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | different body: 958 bytes built, 938 in the node |
| `_Unwind_Resume` | `0x63f0a50` | nothing | static or table |
| `_rjem_sdallocx` | `0x635de30` | foundation: tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallo | not compiled by this harness |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes. Field meanings rest on the callers and on the serializers named above, not on names in the node.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-010-node115-vote-reference-oracle-changes/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.
