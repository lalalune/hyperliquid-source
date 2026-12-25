# JSON reader of the spot state of one user

- Component: risk; dependencies: none. Issues: #3916, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `27598f7c24`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (4,754 bytes, 4,460 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1e61950` | 4,754 | main | `JSON reader of the spot UserState (serde_json StrRead, array or object, three defaults)` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

Observed: 0x1e61950 (4,754 bytes) reads a record of three fields from JSON text (serde_json, `StrRead`), as an array or an object. The keys are `b`, `D` and `S`; all three have defaults, so that no field is missing. `b` is a sorted map read through 0x2d752d0, `D` a sorted map read through 0x2d8ddd0 and `S` a record read through 0x1eecc90. The reader of the perpetual state 0x1e5b990 calls the same 0x2d8ddd0 and 0x1eecc90 (RE-007-node115-user-state-json). The sequence reader 0x1dbf800 calls this function for the map from a user to its state (0x2b58580). A repeated field is an error, an unknown field is skipped. Owner: the caller chain 0x1e61950 <- 0x1dbf800 <- 0x2b58580 <- 0x1e303c0 <- 0x1eeeca0 ends in the reader of the spot clearinghouse, whose sources (l1/spot_clearinghouse) belong to risk.
Inferred: the names and meanings of the types (balances per token, daily volumes, totals).
Harness: crates `l` (`fam_a_decode`, record types) and `u` (integer) are copies from this project (the files of RE-001-node115-second-band-removal-set). The final crate reads the record. All other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- Three codegen units.
- Further users: the perpetual state and the record of the priority tracker, and a by-value walk over a tree with the rows of `b`, so that the drop of `b` opens the walk and calls `dying_next` (0x2441210). There is no such walk for `D`.
- The address of the drop of the record taken once (`dropper`).
Not claimed: the target of a call or data reference beyond the recorded bindings, and the types of the other users.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 26 referenced symbols: 18 equal body; 5 different body; 1 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<fam_a_decode::L1Map<fam_a_decode::Token, fam_a_decode::exch::UserBalance> as serde_core::` | `0x2d752d0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2270 bytes built, 1735 in the node |
| `<fam_a_decode::L1Map<fam_a_decode::exch::Date, fam_a_decode::book::AddCrossScaledVlm> as s` | `0x2d8ddd0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave6) | different body: 2314 bytes built, 1736 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<alloc::collections::btree::map::IntoIter<fam_a_decode::Token, fam_a_decode::exch::UserBal` | `0x2441210` | alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V (RE-002-node115-l1map-drop-layouts) | different body: 922 bytes built, 938 in the node |
| `<alloc::collections::btree::map::BTreeMap<fam_a_decode::exch::Date, fam_a_decode::book::Ad` | `0x2470e10` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | same length, 14 fixed bytes differ |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-spot-user-state-json/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-spot-user-state-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
