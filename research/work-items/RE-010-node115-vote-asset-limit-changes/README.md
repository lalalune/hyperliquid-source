# A map of asset limits changed by a map of optional limits

- Component: risk (`0x38b7c70`); dependencies: none. Part of #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- No gate is requested.

**Result.** 1 complete function of the node (559 bytes, 526 equal without masking) equal functions that unmodified rustc 1.95.0 emits for the independent source in `harness`. All bytes outside the relocation fields are equal.

| Node function | Component | Bytes | Equal without masking | Fields | Compiled function |
| --- | --- | ---: | ---: | ---: | --- |
| `0x38b7c70` | risk | 559 | 526 | 10 | `limits::limits::set_limits` |

Builds: `main` is `harness/Cargo.toml`, package `limits`, 4 units, opt-level 3, thin LTO, overflow checks, no further flags.

A callee of the vote-global executors `0x28cd7a0`, `0x538cd30` and `0x5397b50`.

`0x38b7c70` takes a map from index to a nonzero number and, by value, a map from index to an optional nonzero number. A value replaces the entry (`0x3ce0680`), an empty value removes it (`0x3ce6a40`). The executors call it for the maps at `+0x278` and `+0x298` of the first clearinghouse, with the result of `0x46c73f0`.

Owner. No rule of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md) decides; the function is registered under its lead, risk, and that owner is only a lead: the function stands between functions with lines of `l1/src/clearinghouse/margin_table.rs` and `l1/src/clearinghouse/oracle/oracle.rs`, and the maps it changes are fields of a clearinghouse.

What decided the match:

- An `if let` and a `match` in a `for` loop give the same body.
- The unit count decides whether the insertion and the removal take their arguments by reference: with 5 or more units the removal gets the key by value and the body is 428 bytes, with 2 units it is 572 bytes, with 3 and 4 units it equals the target. The harness uses 4 units.

Build devices, not claims about the node: a second user of the map iterator (`walk`) and the second form of the function; the anchors that reach the functions through pointers; stand-in bodies for the insertion and removal of the map. Names of types and crates are inferred or invented.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced symbols: 2 different body; 3 equal body; 1 not compiled by this harness; 1 static or table. "Equal body" means that the harness compiles the callee too and that it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<base::L1Map<usize, core::num::nonzero::NonZero<u64>>>::insert` | `0x3ce0680` | foundation: foundation L1Map<u64, NonZeroU64>::insert [layout stand-in types] (0x3ce0680) | different body: 523 bytes built, 1080 in the node |
| `<base::L1Map<usize, core::num::nonzero::NonZero<u64>>>::remove` | `0x3ce6a40` | foundation: foundation remove (0x3ce6a40) | different body: 482 bytes built, 723 in the node |
| `_Unwind_Resume` | `0x63f0a50` | nothing | static or table |
| `_rjem_sdallocx` | `0x635de30` | foundation: tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallo | not compiled by this harness |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes. Field meanings rest on the callers and on the serializers named above, not on names in the node.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-010-node115-vote-asset-limit-changes/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.
