# Check of both sides of an outcome after a spot order (0x3c090e0)

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f586c0a2dd`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (742 bytes, 688 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c090e0` | 742 | main-u3 | `Outcome registry: check of both sides of an outcome after a spot order (0x3c090e0)` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

`0x3c090e0` (742 bytes) is called through the slot table from three places of the exchange (0x2c22790, 0x55556a0, 0x55581e0) and returns one byte. The semantics were first read by RE-010-node115-exchange-outcome-orders (paired-check); this packet adds a compiled body that is equal outside relocation fields.

Observed in the node code:

* arguments: the outcome registry, the order, the reply of the order book, one pointer that is only passed on, and the spot metadata;
* the index at order+0x28 selects a pair of 0x20 bytes from the vector at metadata+0x00 (bounds panic l1/src/spot_meta.rs:590:25); its first word is the token;
* the token is looked up in the `u64` to `u64` index map at registry+0x00 (single-entry case compared in place, otherwise hash and `get_index_of`); a miss returns 3;
* only when the 16-bit tag of the reply is 0x1a2, the words at +0x260 of all rows (stride 0x288) are added. An overflow is reported through 0x4524e40 with location l1/src/qtys/mod.rs:831:1 and gives the maximum. The sum itself is not used. Then the first dword of the order must be 1, otherwise the result is 5, and the word at +0x258 of the first row is kept if there is a row;
* the value found first is the key in the index map at registry+0x90 (rows of 0x90 bytes, stride 0xa0); a miss returns 4;
* 0x469f430 is called twice with the same four captured words, with 0 and the row, then with 1 and the row + 0x20. Both calls happen before either result is tested. The first refusal is returned, otherwise 0x25.

Inferred: all names, that 0x1a2 and 0x25 stand for `Ok`, that the word at +0x260 is a size, and that the first word of the order is the tag of an optional value.

What decided the match: the two lookups are methods that take the key by value and return a `Result`; the two results are one pair that a helper of the row returns (their slots are adjacent and shared with the lookup keys); the kept value of the first row is bound twice, so that its two words are stored together after the branches; the reply holds a `Cell`, because the node reads the length of the rows again after the loop. The last point only shows that the compiler could not assume the reply to be unchanged; the `Cell` is a stand-in for the real reason.

Build devices (not claims about the node): the function `users` as a further user of the maps, so that hashing and lookup stay out of line; a stand-in body for the closure 0x469f430, made too large to inline by a row of `black_box` statements and not compared here; the overflow report in a crate of its own, so that it is called through the slot table; 3 codegen units (16 give the same code).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 3 different body; 3 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<u64, outcome_pair_check::Outcome>>::hash::<u64>` | `0x47172c0` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h19dee1 (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 371 in the node |
| `<outcome_pair_check::Registry>::check_pair::{closure#1}` | `0x469f430` | nothing | different body: 834 bytes built, 991 in the node |
| `base::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 60 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/mod.rs:831:1`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-outcome-pair-check/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-outcome-pair-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
