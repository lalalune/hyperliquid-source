# JSON reader of the delayed actions, second copy

- Component: action-wire; dependencies: none. Issues: #3912, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e8fbc1d256`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (9,823 bytes, 9,186 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4030810` | 9,823 | main | `serde_json StrRead deserialize_struct for ActionDelayer, second copy` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x4030810 (9,823 bytes) reads the record `ActionDelayer` from JSON text (serde_json, `StrRead`). It accepts an array or an object. Fields in the order of the key table: `delayed_actions`, `user_to_n_delayed_actions`, `ldb`, `n_total_delayed_actions`, `max_n_delayed_actions`, `delay_scale`. The first three are sorted maps with the readers 0x3c978f0, 0x3c99c90 and 0x3c780e0; the counts go through 0x3ef3110 and the scale through 0x3fbc520. `ldb` and `delay_scale` have defaults (an empty map and 1.0). It is the second copy of 0x1f42c60 (RE-010-i3919-exchange-state-readers) and differs in inlining: the drop of the serde_json error code is open around the drop of `io::Error` (0x3f38b20), and two of the three map drops walk the tree in place (0x3905a40, 0x3905690).
Inferred: the names of the types, and the action inside a delayed action, which is a stand-in with 226 variants of 240 bytes (this function only calls the readers and drops around it).
Harness: crates `l` (`fam_a_decode`, record types) and `u` (integer) are copies from this project (RE-001-node115-second-band-removal-set). The final crate reads this record alone. All other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- A by-value walk over a tree of each of the three row types: a second user of `dying_next`, so that the reader calls it and opens the loop around it.
- Two further users of the drop of `io::Error` in the module of the deserializer (`KeepIoDrop`).
- `#[inline(never)]` on these users. Default unit count.
Not claimed: the target of a call or data reference beyond the recorded bindings.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 36 referenced symbols: 23 equal body; 8 different body; 2 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<core::marker::PhantomData<f64> as serde_core::de::DeserializeSeed>::deserialize::<&mut se` | `0x3fbc520` | serde_json 1.0.154: <&mut serde_json::de::Deserializer<R> as serde_core::de::Des (RE-002-node115-json-primitive-visitors-link) | different body: 377 bytes built, 370 in the node |
| `<fam_a_decode::L1Map<fam_a_decode::Time, alloc::vec::Vec<fam_a_decode::misc::DelayedAction` | `0x3c978f0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2515 bytes built, 1803 in the node |
| `<fam_a_decode::L1Map<fam_a_decode::User, fam_a_decode::Time> as serde_core::de::Deserializ` | `0x3c780e0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave4) | different body: 2327 bytes built, 1729 in the node |
| `<fam_a_decode::L1Map<fam_a_decode::User, usize> as serde_core::de::Deserialize>::deseriali` | `0x3c99c90` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2502 bytes built, 1729 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<alloc::collections::btree::map::IntoIter<fam_a_decode::User, fam_a_decode::Time>>::dying_` | `0x3905a40` | alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V (RE-002-node115-l1map-drop-layouts) | same length, 769 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<fam_a_decode::User, usize>>::dying_next` | `0x3905690` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |
| `<alloc::collections::vec_deque::VecDeque<(fam_a_decode::Time, alloc::vec::Vec<fam_a_decode` | `0x458dcb0` | alloc (rustc-1.95.0-sysroot) VecDeque::drop for a row layout read from the node  (RE-001-i3906-foundation-relocations-wave5) | different body: 769 bytes built, 738 in the node |
| `<alloc::collections::btree::map::IntoIter<fam_a_decode::Time, alloc::vec::Vec<fam_a_decode` | `0x393dc20` | core::ptr::drop_in_place::<alloc::collections::btree::map::IntoIter<[u8; 12: usi (RE-001-vector-drains-393bb00) | different body: 305 bytes built, 290 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-action-delayer-json/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-action-delayer-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
