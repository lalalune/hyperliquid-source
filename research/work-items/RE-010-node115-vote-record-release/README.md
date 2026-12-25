# Release of an optional vote record

- Component: foundation (`0x2933d10`); dependencies: none. Part of #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- No gate is requested.

**Result.** 1 complete function of the node (411 bytes, 359 equal without masking) equal functions that unmodified rustc 1.95.0 emits for the independent source in `harness`. All bytes outside the relocation fields are equal.

| Node function | Component | Bytes | Equal without masking | Fields | Compiled function |
| --- | --- | ---: | ---: | ---: | --- |
| `0x2933d10` | foundation | 411 | 359 | 13 | `app::release` |

Builds: `main` is `harness/Cargo.toml`, package `app`, 16 units, opt-level 3, thin LTO, overflow checks, additional rustc flag `-Cllvm-args=-import-instr-limit=50`.

`0x2933d10` takes a record of 128 bytes by value and releases it. The vote-global executor `0x28cd7a0` and its relatives use it for the vote that a withdrawal removed. The first word is both the capacity of a text and the tag of the option: with the empty tag nothing happens. Otherwise the text is freed, then the map at `+0x18` (as a tree through `0x2478840`, or as a deque of 40-byte rows through `0x24af0b0`), then the map at `+0x48` (as a tree through `0x2474d20`, or as a deque of 32-byte rows without destructors).

Owner: foundation, rust-core, by rule R2 of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md): the body is only the release of a value, moved into the function.

What decided the match:

- The function moves the whole record to its frame before it releases it. `record.map(drop)`, `if let Some(v) = record { drop(v) }` and `record.map_or((), drop)` all give the target's body; the harness uses the first. `for vote in record {}` gives a shorter one.
- The build uses `-Cllvm-args=-import-instr-limit=50`. With the default limit the thin LTO brings the release of the second map into the cleanup path, and the best form differs from the target in 19 of 111 instructions.

Build devices, not claims about the node: the flag above; types that only repeat the layout and the drop behavior of the node's record (field names are invented, key and value types follow the row sizes and the callees); the anchors that keep the callees out of line.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced symbols: 2 different body; 3 equal body; 1 not compiled by this harness; 1 static or table. "Equal body" means that the harness compiles the callee too and that it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::BTreeMap<[u8; 20: usize], u64> as core::ops::drop::Drop>::drop` | `0x2474d20` | foundation: core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layout-equiv | different body: 695 bytes built, 845 in the node |
| `<alloc::collections::btree::map::BTreeMap<(), app::Votes> as core::ops::drop::Drop>::drop` | `0x2478840` | foundation: <alloc::collections::btree::map::BTreeMap<alt_state_decode::Address, alt_state_decode::U | different body: 194 bytes built, 206 in the node |
| `_Unwind_Resume` | `0x63f0a50` | nothing | static or table |
| `_rjem_sdallocx` | `0x635de30` | foundation: tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallo | not compiled by this harness |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes. Field meanings rest on the callers and on the serializers named above, not on names in the node.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-010-node115-vote-record-release/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.
