# Pending state heights: the retain step that moves heights with a quorum to the ready rows

- Component: abci; dependencies: none. Issues: #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e0e14b2f32`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (12,922 bytes, 12,154 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x239b320` | 2,059 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (tree step, keys at 0x28ae690) (0x239b320)` |
| `0x239c8a0` | 2,059 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (tree step, keys at 0x28ae260) (0x239c8a0)` |
| `0x24a7ef0` | 1,562 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (ring step, keys at 0x28ae690) (0x24a7ef0)` |
| `0x24a8510` | 1,562 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (ring step, keys at 0x28ae260) (0x24a8510)` |
| `0x51515f0` | 2,059 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (tree step, second copy set) (0x51515f0)` |
| `0x51520f0` | 2,059 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (tree step, second copy set) (0x51520f0)` |
| `0x57d44d0` | 1,562 | main-u8 | `Pending state heights: move a height with a quorum to the ready rows, drop old ones over the budget (ring step, second copy set) (0x57d44d0)` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

### What the functions do

The state keeps an ordered map from height to the time at which the height was added (`L1Map<u64, NaiveDateTime>`). Seven functions are the per-row step of one `retain` over that map: 0x24a7ef0, 0x24a8510 and 0x57d44d0 (1,562 bytes, map stored as a ring) and 0x239b320, 0x239c8a0, 0x51515f0 and 0x51520f0 (2,059 bytes, map stored as a tree: `ExtractIf::next` with the same closure).

Observed for one row (offsets of 0x24a7ef0):

* The configured delay in seconds (f64 behind the capture at +0x18) becomes a duration (0x15ed960) and is added to the row's time; a time outside the chrono range becomes the constant at 0x4679d0.
* `now >= time + delay`: the quorum lookup for the height runs (0x28ae690, 0x28ae260, 0x53779c0 or 0x5377df0). Without a quorum the row is dropped. With one, the signers map is consumed, every signing key is translated to an address with the registry word at +0x58 as the epoch (vector collector 0x2357040 or 0x5b7a830), the rows become a map again (0x2dafd30 or 0x4dc0330), and a 104-byte row (height, 96-byte quorum) is pushed to the ready vector. The row leaves the pending map.
* Otherwise, if `now >= time + 60 s` and the number of rows already dropped here is below a budget, the counter goes up and the row is dropped. All other rows stay.

A `Once` at 0x64f01c0 (.data) is checked between the lookup and the translation; its value is not used.

### Inferred

The names, the `1000` in the budget of the enclosing function (that function is not compared here), the names of the quorum fields and the identity of the two maps in it. The two digest types are inferred from the two quorum functions. The error type of the registry is a stand-in with the right size (0x80) and tag width.

### Build devices

* 8 codegen units. Callees that the node calls are `#[inline(never)]` stand-ins (quorum lookup, address lookup, `from_rows`, the `Once` user).
* The large arm of `L1Map::into_iter` binds the tree, its iterator and the enum value to locals. These extra moves decide the order in which LLVM creates the PHI nodes of the 72-byte iterator, and with it one register choice (`cmove rsi, rcx` before `setne dil`). The plain spelling `Rows::Large(rows.into_iter())` differs only there. That the node's source has such moves is not shown, only that they give its bytes.
* `l1::keep` is `#[inline(never)]`, so that the crate below owns `RawVec::grow_one` and the call goes through the GOT.

### Open

0x57d3eb0 (1,565 bytes) is the eighth copy; it drops the pair of maps at +8 of the row and is not equal yet. The collectors 0x2357040 and 0x5b7a830 are not equal yet.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 31 referenced symbols: 18 different body; 10 equal body; 3 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<base::l1_map::L1Map<[u8; 20], [u64; 9]>>` | `0x242aa80` | Rust drop_in_place for L1Map (RE-002-node115-l1map-drop-layouts) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base::l1_map::L1Map<[u8; 20], [u64; 9]>>` | `0x24ab9b0` | Rust drop_in_place for L1Map (RE-002-node115-l1map-drop-layouts) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base::l1_map::L1Map<[u8; 20], [u64; 9]>>` | `0x51b2160` | core (rustc-1.95.0-sysroot) _ZN4core3ptr210drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-iterator-owner-link) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base::l1_map::L1Map<[u8; 20], [u64; 9]>>` | `0x57d86d0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr210drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-iterator-owner-link) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<(u64, l1::Quorum<[u8; 20], l1::Digest<1>>)>` | `0x24298f0` | core::ptr::drop_in_place::<(u64, alt_state_decode::HashHardQuorum<alt_state_deco (RE-001-node115-state-json-readers) | different body: 159 bytes built, 264 in the node |
| `core::ptr::drop_in_place::<(u64, l1::Quorum<[u8; 20], l1::Digest<1>>)>` | `0x24aabb0` | core::ptr::drop_in_place::<(u64, alt_state_decode::HashHardQuorum<alt_state_deco (RE-001-node115-state-json-readers) | different body: 159 bytes built, 264 in the node |
| `core::ptr::drop_in_place::<(u64, l1::Quorum<[u8; 20], l1::Digest<1>>)>` | `0x51b0710` | core::ptr::drop_in_place, type not identified: 7 of 7 references agree (RE-002-node115-harness-rematch-04) | different body: 159 bytes built, 362 in the node |
| `core::ptr::drop_in_place::<(u64, l1::Quorum<[u8; 20], l1::Digest<1>>)>` | `0x57d8f70` | core::ptr::drop_in_place, type not identified: 7 of 7 references agree (RE-002-node115-harness-rematch-04) | different body: 159 bytes built, 362 in the node |
| `<node115_abci_pending_steps::tracker::History<l1::Digest<1>>>::quorum` | `0x28ae260` | same compiled body as node115-i3914-l1-shared-get-quorum-53779c0, but 2 of 14 ca (RE-001-node115-exact-copy-registration) | different body: 53 bytes built, 1060 in the node |
| `<node115_abci_pending_steps::tracker::History<l1::Digest<1>>>::quorum` | `0x28ae690` | same compiled body as node115-i3914-l1-shared-get-quorum-53779c0, but 2 of 14 ca (RE-001-node115-exact-copy-registration) | different body: 53 bytes built, 1060 in the node |
| `<node115_abci_pending_steps::tracker::History<l1::Digest<1>>>::quorum` | `0x53779c0` | RawSignatureTracker::get_quorum<u64, Digest, Digest, Address, Sig> (RE-010-node115-l1-shared-quorum-and-get-twins) | different body: 53 bytes built, 1060 in the node |
| `<node115_abci_pending_steps::tracker::History<l1::Digest<1>>>::quorum` | `0x5377df0` | RawSignatureTracker::get_quorum<u64, Digest, Digest, Address, Sig> twin (RE-010-node115-l1-shared-quorum-and-get-twins) | different body: 53 bytes built, 1060 in the node |
| `<base::l1_map::L1Map<[u8; 20], [u64; 9]>>::from_rows` | `0x2dafd30` | exact copy of node115-abci-replay-map-4dc0330; every callee and data referent is (RE-001-node115-exact-copy-registration) | different body: 295 bytes built, 297 in the node |
| `<base::l1_map::L1Map<[u8; 20], [u64; 9]>>::from_rows` | `0x4dc0330` | Replay address map from remapped 96-byte rows (RE-009-abci-replay-map) | different body: 295 bytes built, 297 in the node |
| `<alloc::vec::Vec<([u8; 20], [u64; 9])> as alloc::vec::spec_from_iter::SpecFromIter<([u8; 2` | `0x2357040` | nothing | different body: 2029 bytes built, 2501 in the node |
| `<alloc::vec::Vec<([u8; 20], [u64; 9])> as alloc::vec::spec_from_iter::SpecFromIter<([u8; 2` | `0x5b7a830` | nothing | different body: 2029 bytes built, 2213 in the node |
| `base::duration_from_seconds` | `0x15ed960` | foundation duration from seconds (RE-001-i3906-foundation-relocations-wave2) | different body: 141 bytes built, 545 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bc210` | alloc (1.95.0) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h8204dc5a4109f7d (RE-002-node115-rawvec-layout-link) | different body: 38 bytes built, 100 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-pending-steps/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-abci-pending-steps/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
