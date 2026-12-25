# Readers of the two maps from a user to a book user state, copies that keep the length hint

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3602a03145`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,942 bytes, 2,804 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5970100` | 1,471 | main | `L1Map visit_map (MessagePack) of rows from a 20-byte user key to an 88-byte book user state` |
| `0x597dba0` | 1,471 | main | `L1Map visit_map (MessagePack) of rows from a 20-byte user key to an 88-byte book user state` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x5970100 and 0x597dba0 (1,471 bytes each) are the same code outside relocation fields. Each is a `visit_map` that rmp-serde calls (0x48e7150 and 0x4944230). The rows have 112 bytes and the first allocation holds at most 0x2492 of them (1 MiB divided by the row size). The key is read through 0x479cce0 as a newtype with the name `User`. The value is read through `any_inner` (0x4a20980 and 0x4c02160) in its serde form and then converted (0x58c25f0 and 0x58c2440, both known as the step from `UserStateSerde` to the book user state). When the vector is full it grows through `RawVec::grow_one` 0x43bc360; the rows go to `from_unique_rows` (0x4dbba70 and 0x4db3300), whose `None` gives the error "duplicate key". The rows that are left are dropped through a drop of the whole row (0x5b0b170 and 0x5b0b0a0). For a zero length hint the clamped hint is stored as the capacity without a second clear of the register, as in 0x596f890 (RE-001-node115-l1map-hinted-margin-rows).
Inferred: the names. Which of the two functions belongs to the perpetual book and which to the spot book is not claimed; both markets give the same body in the harness, and one of them stands for both.
Harness: crate `r` (`user_rows`) holds the book user state, adapted from RE-001-node115-foundation-book-user-rows (this project), and reads the maps. The key type is in crate `family_b` (with its integer crate `u`) and the map in crate `state_map_b`; both are copies of the crates in RE-001-node115-l1map-hinted-margin-rows. All other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- 8 codegen units for crate `user_rows`.
- `#[inline(always)]` on `deserialize` of the state, and a second user of the conversion (`keep_into`, feature `c2`), so that the reader contains the first and calls the second. With `#[inline(never)]` on the conversion the call goes through a slot, which the node does not do.
- The results of the reads are leaked (feature `fg`). A drop of the map in the same unit uses the drop of the state alone; then the drop of a row is opened in the reader and one `add rdi, 0x18` is left over.
- Extra maps and drops (`vault`, `x0`, `x3`, `x4`, `v2`, `v3`, `d1`, `d2`, `d3`) and filler functions (`f0`, `f3`, `f5`), found by a search. They only decide which code shares a unit. The other features of the crate are off.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers. Open: 0x59bff80 (751 bytes), a sequence reader of the same band.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 8 different body; 7 equal body; 2 same length; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `state_map_b::map::L1Map<K,V>::from_unique_rows` | `0x4db3300` | same compiled body as node115-fp-map-bulk-drop-3cb2d50, but 2 of 14 callee/data  (RE-001-node115-exact-copy-registration) | same length, 145 fixed bytes differ |
| `state_map_b::map::L1Map<K,V>::from_unique_rows` | `0x4dbba70` | same compiled body as node115-fp-map-bulk-drop-3cb2d50, but 2 of 14 callee/data  (RE-001-node115-exact-copy-registration) | same length, 145 fixed bytes differ |
| `core::ptr::drop_in_place<user_rows::user::CurrentState<user_rows::user::SizedMarket<family` | `0x5957d20` | core::ptr::drop_in_place, type not identified: 10 of 11 references agree, 1 diff (RE-001-i3906-foundation-relocations-wave5) | different body: 112 bytes built, 202 in the node |
| `core::ptr::drop_in_place<user_rows::user::CurrentState<user_rows::user::SizedMarket<family` | `0x5957df0` | core::ptr::drop_in_place, type not identified: 10 of 11 references agree, 1 diff (RE-001-i3906-foundation-relocations-wave6) | different body: 112 bytes built, 202 in the node |
| `core::ptr::drop_in_place<(family_b::User,user_rows::user::CurrentState<user_rows::user::Si` | `0x5b0b0a0` | drop_in_place of A209<8> (map, u64 vector and L1Map of 224-byte rows whose drop  (RE-001-i3906-foundation-relocations-wave5) | different body: 176 bytes built, 204 in the node |
| `core::ptr::drop_in_place<(family_b::User,user_rows::user::CurrentState<user_rows::user::Si` | `0x5b0b170` | drop_in_place of A209<8> (map, u64 vector and L1Map of 224-byte rows whose drop  (RE-001-i3906-foundation-relocations-wave6) | different body: 176 bytes built, 204 in the node |
| `rmp_serde::decode::Deserializer<R,C>::any_inner` | `0x4a20980` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-006-book-visitors-194c500) | different body: 7809 bytes built, 7583 in the node |
| `rmp_serde::decode::Deserializer<R,C>::any_inner` | `0x4c02160` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-006-book-visitors-194c500) | different body: 7809 bytes built, 7583 in the node |
| `user_rows::user::CurrentState<M>::convert` | `0x58c2440` | orderbook From impl turning UserStateSerde into BookUserState (serde from): take (RE-010-i3924-book-user-state-from) | different body: 786 bytes built, 431 in the node |
| `user_rows::user::CurrentState<M>::convert` | `0x58c25f0` | orderbook From impl turning UserStateSerde into BookUserState (serde from): take (RE-006-i3915-orderbook-relocations-wave2) | different body: 786 bytes built, 431 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-hinted-user-rows/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-hinted-user-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
