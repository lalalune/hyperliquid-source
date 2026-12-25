# A TWAP leaves its tracker with a last event: three perpetual and three spot copies

- Component: orderbook; dependencies: none. Issues: #3915.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f538bb3afd`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (5,115 bytes, 4,792 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2d32af0` | 750 | main-u6 | `node115_twap_removal::removal::finish_spot::<node115_twap_removal::state::ShortState>` |
| `0x2d32de0` | 955 | main-u6 | `node115_twap_removal::removal::finish::<node115_twap_removal::state::ShortState>` |
| `0x5a17dd0` | 955 | main-u6 | `node115_twap_removal::removal::finish::<node115_twap_removal::state::ShortState>` |
| `0x5a18190` | 955 | main-u6 | `node115_twap_removal::removal::finish::<node115_twap_removal::state::LongState>` |
| `0x5a18550` | 750 | main-u6 | `node115_twap_removal::removal::finish_spot::<node115_twap_removal::state::ShortState>` |
| `0x5a18840` | 750 | main-u6 | `node115_twap_removal::removal::finish_spot::<node115_twap_removal::state::ShortState>` |

Builds: `main-u6` is `harness/Cargo.toml`, 6 units.

**What the functions do.** `fn(tracker, user: &[u8; 20], id: u64, status, state, events: &mut Vec<Event>)`, six registers: tracker rdi,
user rsi, ID rdx, status by pointer rcx (24 bytes, passed by value), state r8, events r9.

1. The user is copied and the TWAP is taken out of the tracker (0x2d2c6e0 / 0x5a10250 perpetual, 0x2d2d020 / 0x5a10560 spot). An error is
   dropped without a trace, then the status is dropped (only its text variant owns memory).
2. The result is a 0x70-byte record: tag 0 = waits for its trigger price, tag 1 = runs, payload at +8.
3. Perpetual only: asset / 10000 selects the clearinghouse (asset at payload +0x10 or +0; `Vec` at state +0x7c0 in 0x2d32de0 and 0x5a17dd0,
   at +0x1330 in 0x5a18190, stride 0x510). Outside the vector the function panics in `unwrap` at
   `l1/src/dex_registry/clearinghouses.rs:11:29` with error 0x156. The error value is built before the bounds decision is used and
   dropped through 0x44e0810, so the source is `get(dex).ok_or(error)` and not `ok_or_else`.
4. The 0x78-byte display record comes from 0x2a81a70 / 0x5182b60 (running) or 0x2a81140 / 0x5181da0 (trigger); spot: 0x2a81550 / 0x5182640
   and 0x2a80cb0 / 0x51821b0, with the spot metadata at state +0x90.
5. Event variant 4 is pushed: display record and status at +8 (0x90 bytes), ID at +0x98, the 12-byte block time (state +0x60) at +0xa0, the
   user at +0xac. The event has 0x2b8 bytes in the perpetual and 0x2c8 bytes in the spot market.

This agrees with the behaviour that RE-006-twap-finish-115 derived by evaluating the bytes of 0x5a17dd0, 0x5a18190, 0x5a18550 and 0x5a18840;
the two copies 0x2d32de0 and 0x2d32af0 of the other crate are new here.

**Observed**: offsets, sizes, constants, order of loads and stores, call targets, panic location. **Inferred**: all names; that status 1 means
terminated and 2 finished (the callers pass these two); that the tag bit separates waiting and running TWAPs.

**What the source shape shows.**
- The status, the user and the time are copied in this order before the display record. That is a constructor with the arguments
  (status, user, time, record, ID), not a struct literal with the record first.
- The user copy stays at its place only when the code that builds the event was optimized as a function of its own that loads the user
  reference from memory. With a plain `&User` argument LLVM's InstCombine reads the user late. So the event is built in a closure that
  captures the user, the time and the ID by reference and takes (record, status).
- The address of the block time is computed in an earlier block (`add r12, 0x60` after the calls): the closure captures a reference to the
  field, and a call that a later stage removed stood between that point and the copy.
- `Err(e) => drop(e)` copies the error before the drop and tests a 32-bit tag; `let else` or `Err(_)` would drop it in place.

**Build devices**: 6 or more codegen units (6 are used here); `#[inline(never)]` on the functions, the two `take` stand-ins, the display records
and one user of each `Vec::push` in the crate `events`, which owns `RawVec::grow_one`; the call `trace(..)` in the closure, a diagnostic
function in a unit of its own that LLVM removes after the ThinLTO import (what the node has at this place is unknown); the crate `l1err` with a
0x70-byte error whose payloads force a drop glue with a possible write; the crate `lookup`, which owns the second drop glue copy; a
trait gives the two state layouts one source. The bodies of `take` and of the display records are stand-ins and are not registered.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 26 referenced symbols: 21 different body; 2 equal body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<events::Event>` | `0x2ddacb0` | exact copy of node115-i3919-iter-records-2776340; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 333 bytes built, 1226 in the node |
| `core::ptr::drop_in_place::<events::Event>` | `0x5a3e1d0` | nothing | different body: 333 bytes built, 1299 in the node |
| `core::ptr::drop_in_place::<events::SpotEvent>` | `0x2ddd6e0` | exact copy of node115-i3919-iter-records-2777790; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 333 bytes built, 1226 in the node |
| `core::ptr::drop_in_place::<events::SpotEvent>` | `0x5a40ae0` | nothing | different body: 333 bytes built, 1299 in the node |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x2df6730` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 460 bytes built, 488 in the node |
| `core::ptr::drop_in_place::<l1err::L1Error>` | `0x5a4a6f0` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 460 bytes built, 842 in the node |
| `<node115_twap_removal::tracker::Tracker>::take` | `0x2d2c6e0` | exact copy of node115-re004-spot-trigger-removal-2d2d020; every callee and data  (RE-001-node115-exact-copy-registration) | different body: 37 bytes built, 2361 in the node |
| `<node115_twap_removal::tracker::Tracker>::take` | `0x5a10250` | TWAP secondary-first take (RE-006-i3915-twap-take) | different body: 37 bytes built, 779 in the node |
| `<node115_twap_removal::tracker::SpotTracker>::take` | `0x2d2d020` | Spot TWAP two-store removal and running-account cleanup (RE-004-node115-spot-trigger-removal) | different body: 37 bytes built, 2361 in the node |
| `<node115_twap_removal::tracker::SpotTracker>::take` | `0x5a10560` | TWAP secondary-first take (RE-006-i3915-twap-take) | different body: 37 bytes built, 779 in the node |
| `node115_twap_removal::view::spot_running` | `0x2a81550` | Spot TWAP running view, key and quantity scaling (RE-004-node115-spot-twap-placement) | different body: 202 bytes built, 1304 in the node |
| `node115_twap_removal::view::spot_running` | `0x5182640` | exact copy of node115-re004-spot-twap-placement-2a81550; every callee and data r (RE-001-node115-exact-copy-registration) | different body: 202 bytes built, 1304 in the node |
| `node115_twap_removal::view::spot_trigger` | `0x2a80cb0` | Spot TWAP trigger view, key and quantity scaling (RE-004-node115-spot-twap-placement) | different body: 202 bytes built, 1167 in the node |
| `node115_twap_removal::view::spot_trigger` | `0x51821b0` | exact copy of node115-re004-spot-twap-placement-2a80cb0; every callee and data r (RE-001-node115-exact-copy-registration) | different body: 202 bytes built, 1167 in the node |
| `node115_twap_removal::view::running` | `0x2a81a70` | nothing | different body: 202 bytes built, 1202 in the node |
| `node115_twap_removal::view::running` | `0x5182b60` | nothing | different body: 202 bytes built, 1202 in the node |
| `node115_twap_removal::view::trigger` | `0x2a81140` | trigger perpetual TWAP trigger view, size and price scaling (RE-004-node115-perp-twap-trigger) | different body: 198 bytes built, 1029 in the node |
| `node115_twap_removal::view::trigger` | `0x5181da0` | exact copy of node115-re004-perp-trigger-2a81140; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 198 bytes built, 1029 in the node |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 460 bytes built, 842 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x5962310` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17ha (RE-002-node115-rawvec-layout-link) | different body: 43 bytes built, 100 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x59630a0` | alloc::raw_vec::RawVec<T, A>::grow_one: 2 of 2 references agree (RE-002-node115-harness-rematch-05) | different body: 43 bytes built, 100 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:11:29`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-twap-removal-event/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-twap-removal-event/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
