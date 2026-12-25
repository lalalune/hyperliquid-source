# revm 41.0.0 CREATE and CREATE2 handlers of all five EVM opcode tables, and calculate_caller_fee

- Component: evm, foundation; dependencies: vendored-crates. Issues: #11389 #3918.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `cebe03c38b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (11,228 bytes, 10,602 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2973440` | 1,182 | one_unit | `revm-handler 41.0.0 pre_execution::calculate_caller_fee` |
| `0x299b760` | 1,848 | one_unit | `revm-interpreter 41.0.0 instructions::contract::create::<true> (CREATE2), entry 0xf5 of the tables 0x6441210 and 0x6441f00` |
| `0x299bea0` | 1,615 | one_unit | `revm-interpreter 41.0.0 instructions::contract::create::<false> (CREATE), entry 0xf0 of the tables 0x6441210 and 0x6441f00` |
| `0x4338c10` | 1,625 | table_unit | `revm-interpreter 41.0.0 instructions::contract::create::<false> (CREATE), entry 0xf0 of the tables 0x6485ef8 and 0x6486c60` |
| `0x4339270` | 1,858 | table_unit | `revm-interpreter 41.0.0 instructions::contract::create::<true> (CREATE2), entry 0xf5 of the tables 0x6485ef8 and 0x6486c60` |
| `0x4f07460` | 1,658 | one_unit | `revm-interpreter 41.0.0 instructions::contract::create::<true> (CREATE2), entry 0xf5 of the table 0x649eea0` |
| `0x4f07ae0` | 1,442 | one_unit | `revm-interpreter 41.0.0 instructions::contract::create::<false> (CREATE), entry 0xf0 of the table 0x649eea0` |

Builds: `table_unit` is `harness/Cargo.toml`, units as in its profile; `one_unit` is `harness/Cargo.toml`, units as in its profile.

## What the node code shows

- The entries 0xf0 and 0xf5 of the node's five opcode tables (0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0) are three pairs of functions: one pair for the first two tables,
  one for the next two and one for the last. They differ in how the drop of the previous interpreter action is inlined, which depends on the codegen unit.
- All six test the SHANGHAI fork byte (interpreter +0x1a9) with `cmp 9; jbe`. The unmodified crates.io source of revm-interpreter 41.0.0 gives `cmp 10; jb` in every build tried here and
  in the earlier near misses (RE-002-node115-revm-create-candidates, RE-002-i11389-revm-optional-cfg); nothing else in the body differs because of it.
- In the pairs 0x299bea0/0x299b760 and 0x4f07ae0/0x4f07460 the block for a failed allocation comes one place earlier than in the pair 0x4338c10/0x4339270.

## Why, and what the harness does

- The compiled test depends on the block order. In the crates.io source the fork test stands in the `if` itself, so the temporary with the fork id dies on both edges and the false
  edge is a block of its own; it is emitted first, is empty, and disappears, which leaves the true block directly behind the test. Instruction selection then inverts the test. When
  the condition is bound to a variable (or written `spec_id() as u8 >= SHANGHAI as u8`, or as a block or closure), the false edge leads straight to the common block and the
  test stays as in the node. The harness therefore holds its own copy of the handler, written after the MIT source, with that one change. Which spelling the node's source has is not
  known: all of the ones above compile to the same bytes. The dependency tag is kept because the inlined panic locations are those of revm-interpreter 41.0.0 and every other instruction agrees.
- `Box::new` calls `box_new_uninit(layout)`, which first tests for an empty layout. If some box in the same codegen unit has a zero-sized value, that test survives until jump threading
  removes it and corrects the branch weights: a failed allocation then has the weight 1717128 : 2145766520 (0.0008) instead of 1 : 2000 (0.0005), which moves its block one place up. The function
  `boxed_marker` in the harness boxes a zero-sized value; the crate that models the tables 0x6485ef8 and 0x6486c60 is built without it.
- The rows of 0x4f07460 and 0x4f07ae0 replace the unequal candidates of RE-002-node115-revm-create-candidates and keep their ids and owner (evm).
- As in RE-002-i11389-revm-shared-call-helper, the crate `base` holds the shared `#[inline(never)]` instance of `resize_memory_cold` (0x45244c0).

Build devices, which say nothing about the node's own calls: the cargo features that select transaction runs and tables, `boxed_marker`, and the unit counts (`table_unit` and `one_unit`
in cases.json) were chosen by a search. The host database is a stand-in. ruint is 1.21.1 and alloy-primitives 1.5.2 here; the node's panic locations fit ruint 1.20.0 and
alloy-primitives 1.6.0 to 1.8.1.

`revm_handler::pre_execution::calculate_caller_fee` (0x2973440) comes from the unmodified crate and was found by comparing the whole build with the open functions.

The restated handler follows revm-interpreter 41.0.0, MIT licence, Copyright (c) 2021-2026 draganrakita: see REVM-INTERPRETER-LICENSE-MIT.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 11 equal body; 6 static or table; 2 not compiled by this harness; 1 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<revm_context_interface::result::InvalidTransaction>` | `0x29f1150` | core (rustc-1.95.0-sysroot) _ZN4core3ptr71drop_in_place$LT$revm_context_interfac (RE-002-node115-wave20-alloc-panic-link) | different body: 97 bytes built, 102 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`revm-context-interface/src/cfg/gas_params.rs`, `revm-context-interface/src/transaction.rs`, `revm-handler/src/pre_execution.rs`, `revm-interpreter/src/interpreter/shared_memory.rs`, `revm-interpreter/src/interpreter_types.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-revm-create/harness/Cargo.toml
python3 -B research/work-items/RE-002-i11389-revm-create/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
