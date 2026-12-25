# RE-010 node #115: register an outcome for an existing question (three copies)

- Component: exchange, foundation; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `71b39c1c76`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (5,757 bytes, 5,458 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c607e0` | 1,919 | main | `l1::exchange::Exchange<_>::register_outcome` |
| `0x55dcf10` | 1,919 | main | `l1::exchange::Exchange<_>::register_outcome` |
| `0x55dd690` | 1,919 | main | `l1::exchange::Exchange<_>::register_outcome` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

`0x2c607e0`, `0x55dcf10` and `0x55dd690` are one function of 1,919 bytes in three copies; only call targets differ. Arguments: result pointer (112-byte result, tag 0x1a2 = ok), exchange state, user (20 bytes), question id, action record (names at `+0`, sides at `+0x30`, token at `+0x60`). It adds a new outcome to an existing question. Steps, in the order of the code:

1. The question id must be a key of the index map at state `+0x1b0`, else error 0xfd with the id. A map with one row is compared directly; larger maps go through the hash (`0x47172c0`) and the index lookup.
2. The token must be below the length of the table at state `+0xb8`, else error 0xfa with the token.
3. Limits with one outcome and no question: count at `+0x238` ("outcome limit exceeded"), "active outcome limit exceeded", "question limit exceeded", and fewer than 99,998 rows in both spot tables ("limit exceeded").
4. Unless the user is the zero address: outcomes of this user are counted with a parallel iterator (`0x3ddbac0`) against the maximum at `+0x278` ("too many active outcomes for deployer").
5. The question row (`0x3c0a5b0`); its id at `+0x30` names the fallback outcome. The optional deployer of that outcome (row `+0x78`, stride 0xa0) must equal the user, where the zero address counts as no deployer ("incorrect question deployer"). A missing outcome is error 0x193 / 8.
6. The price of the fallback outcome (`0x3c07530`), the deploy rate limit (`0x3c0a180`), a checked clone of name and description (`0x2b931d0`, `0x3675dd0`), a check against the names of the question (`0x3c0a360`).
7. The outcome is placed with a clone of its two sides (`0x2c5d4b0` / `0x55d8810` / `0x55d7010`) and the new id is added to the question (`0x2c21ec0` / `0x5554e80` / `0x5554660`).

Offsets, sizes, constants, strings and call order are observed. The names and the reading of the counters are inferred.

## What decided the match

* The deployer lookup returns `Result<Option<User>, Code>` through two functions of different codegen units, each with its own `?`. One level stores the first byte of the 20-byte address before the other 19; the node stores it after them.
* The check of the question id returns a `Result` with a small error without data that the caller maps to error 0xfd. With the large error type the two constants of the limit texts change registers.
* The test for the zero address reads its constant from memory: the test sits in a function of another unit.

## Build devices (no claim about the node)

* Module `owners` for the two lookups, 11 codegen units for the library crate (9 to 14 give the same bytes).
* Assertions that always hold in `check_limits` and `question_known`: they stop rustc from inlining these functions before LLVM does.
* `#[inline(never)]` stand-ins for the callees with their observed signature only (`place`, `add_to_question`, `open_question`, `px`, `check_rate`, `check_name`, `checked`), extra users of the maps and clones (`users`, `insert`, `others`, `keep`), and a constant parameter `KIND` that separates the three copies.

Not claimed: the bodies of the stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 14 different body; 7 equal body; 2 static or table; 2 same length. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::names::Names::checked` | `0x3675dd0` | Outcome owned name and description length validation (RE-010-i3919-exchange-template-guard) | different body: 131 bytes built, 185 in the node |
| `l1::exchange::Exchange<_>::add_to_question` | `0x2c21ec0` | nothing | different body: 97 bytes built, 2245 in the node |
| `l1::exchange::Exchange<_>::add_to_question` | `0x5554660` | Adding an outcome to a question and settling its holders at (Rust layout probe) (RE-010-node115-exchange-question-outcome) | different body: 97 bytes built, 2078 in the node |
| `l1::exchange::Exchange<_>::add_to_question` | `0x5554e80` | Adding an outcome to a question and settling its holders at (Rust layout probe) (RE-010-i3919-exchange-relocations-wave3) | different body: 97 bytes built, 2078 in the node |
| `l1::exchange::Exchange<_>::place` | `0x2c5d4b0` | nothing | different body: 224 bytes built, 6134 in the node |
| `l1::exchange::Exchange<_>::place` | `0x55d7010` | nothing | different body: 224 bytes built, 6134 in the node |
| `l1::exchange::Exchange<_>::place` | `0x55d8810` | nothing | different body: 224 bytes built, 6134 in the node |
| `l1::outcomes::Outcomes::check_name` | `0x3c0a360` | Outcome deploy check: no outcome of the question (fallback id, then the BTreeSet (RE-010-i3919-outcome-duplicate-name) | different body: 59 bytes built, 587 in the node |
| `l1::outcomes::Outcomes::check_rate` | `0x3c0a180` | Result<(), ActionError>: outcome deploy rate limit. Err(0x191, "too many outcome (RE-010-i3919-exchange-relocations-wave3) | different body: 59 bytes built, 476 in the node |
| `l1::outcomes::Outcomes::open_question` | `0x3c0a5b0` | Result<&Question, RiskError>: question in the 0x78-bucket map (else 0x193/8), at (RE-007-i3916-risk-relocations-wave1) | different body: 202 bytes built, 466 in the node |
| `<l1::names::Names as core::clone::Clone>::clone` | `0x2b931d0` | Clone the owned outcome name and description (RE-010-i3919-exchange-outcome-clone) | same length, 28 fixed bytes differ |
| `<l1::names::Names as core::clone::Clone>::clone` | `0x5468e80` | exact copy of node115-i3919-outcome-clone-2b931d0; every callee and data referen (RE-001-node115-exact-copy-registration) | same length, 28 fixed bytes differ |
| `indexmap::map::IndexMap<K,V,S>::hash` | `0x47172c0` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h19dee1 (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 371 in the node |
| `indexmap::map::IndexMap<K,V,S>::hash` | `0x47172c0` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h19dee1 (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 371 in the node |
| `indexmap::map::core::IndexMapCore<K,V>::get_index_of` | `0x3ed2b10` | indexmap (2.7.1) _ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of1 (RE-002-node115-indexmap-version-link) | different body: 231 bytes built, 244 in the node |
| `indexmap::map::core::IndexMapCore<K,V>::get_index_of` | `0x3ed2280` | indexmap (2.7.1) _ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of1 (RE-002-node115-indexmap-version-link) | different body: 238 bytes built, 244 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-register-outcome/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-register-outcome/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
