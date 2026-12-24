# RE-010 #3924 · Outcome deployer deactivation 0x2c5f650 (1,070 B, relocation-qualified)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`, issue #3924. Static analysis only. The node file is read, never run.

## Result

`probe/` built with rustc 1.95.0 (ThinLTO, opt-level 3, overflow checks, codegen-units 15, path-only
dependencies, zero `registry+` entries in `probe/Cargo.lock`) gives one 1,070-byte function `deactivate_deployer`. It
equals the complete #115 FDE `0x2c5f650..0x2c5fa7e` in all **1,026 of 1,026 bytes** outside its 11 four-byte
relocation operands (44 bytes). `verify.py` binds every operand to its linked destination:

| offset | kind | destination | binding check |
| --- | --- | --- | --- |
| 0x55 | GOT | 0x64e7e28 → 0x420de90 | row lookup `active_deployer_row` (registered `node115-fp-exchange-deployer-row-420de90`) |
| 0xb2 | GOT | 0x64e0f78 → 0x162a9a0 | chrono `NaiveTime::overflowing_add_signed` |
| 0x12a | GOT | 0x64e0aa0 → 0x16290d0 | chrono `NaiveDate::add_days` |
| 0x1df, 0x1e6, 0x1ed | PC32 | 0x4679d0 / d8 / d4 | `NaiveDateTime::MAX` date, nanoseconds, second of day (bytes compared) |
| 0x212 | PC32 | 0x60e917 | `min staking duration not met` (28 bytes compared) |
| 0x2b2 | PLT32 | 0x3ddbac0 | rayon `bridge::Callback::callback` of the deployer count (12 callers in #115) |
| 0x2c3 | PC32 | 0x60e933 | `deployer has active outcomes` (28 bytes compared) |
| 0x32e | GOT | 0x64dfb50 | `memcmp` (GLOB_DAT, dynamic symbol name checked) |
| 0x3e3 | PLT32 | 0x4554ae0 | sorted-ring search (registered `node115-foundation-map-search-4554ae0`) |

Two builds give the same body. Each of the 1,070 single-bit changes of the target body is rejected
(1,026 instruction mismatches, 44 linked-operand mismatches), as are a changed value in each of the 4 GOT slots and
a renamed source symbol for each of the 6 GOT/PLT operands. One window,
`node115-i3924-venue-deactivate-2c5f650`, is registered in `research/byte-windows/action-dispatch-3924-dec24.json`.
No window covered this extent before. Callees get no credit.

## Observations (from the #115 bytes)

* Arm 88, operation 0, reached from the venue handler 0x2668210 (see `../RE-010-node115-venue-handler/`).
* `+0x42ac` nonzero → tag 0x108. `+0x2a8` nonzero → tag 0x193 with byte 7.
* GOT call 0x420de90 with `(out, user, state + 0xd8)`. A tag other than 0x1a2 is copied out whole (0x70 bytes).
  On success the 20 address bytes at out+8 and the row pointer at out+0x20 are read.
* The row's NaiveDateTime at +0x40 is advanced by 0xf14280 seconds (183 days) through chrono's
  `checked_add_signed`. The range checks before `add_days` and the pointer selection of the static
  `NaiveDateTime::MAX` match the matched cooldown body 0x2c59360. The current time at state+0x60 must be strictly
  later, otherwise 0x191 `min staking duration not met`.
* A rayon `par_iter().map().filter().count()` over the 0xa0-byte rows of the slice at state+0x170 compares the
  `Option<Address>` at +0x78 (inner fold 0x3ebdf70). A nonzero count gives 0x191 `deployer has active outcomes`.
* Last, the deployer map at state+0x218 is either a B-tree (searched inline, 20-byte keys at node+0x378, values of
  0x50 bytes) or a sorted ring (niche `cap == i64::MIN` selects the tree; ring entries 0x68 bytes, search 0x4554ae0).
  If the row is found and its byte at +0x4c is 1, the byte is cleared. The result is tag 0x1a2.

## Source levers (inferences, found by scanning variants in ignored `work/vd/`)

* The deadline comes from a non-generic helper in **another crate** (`support::saturating_add`, the form used for
  0x2c59360). ThinLTO inlines it late, which keeps the three field pointers to the static `MAX`. Any in-crate form
  (`unwrap_or`, `as_ref().unwrap_or(&MAX)`, `match`) gives value selects with immediates.
* `Map`/`Ring` live in the upstream crate, so `Map::get_mut` survives MIR inlining. The B-tree `get_mut` is then
  inlined at a non-cold call site, as in the node. In the calling crate it stays a call (cold-callsite threshold 45).
* `fn retire(&mut self, user: Address) { let key = user; .. get_mut(&key) }` keeps the node's second 20-byte key copy
  at rsp+0x50. `active_count(user: Address)` keeps the closure's copy at rsp+0xc0.
* `let since = row.activated;` before `let now = state.now;` gives the node's load order. A nested
  `if now > deadline { .. Ok(()) } else { Err(..) }` keeps the two 0x191 tag stores in their own blocks.
  With an early `return Err` LLVM merged them, which cost 16 bytes.
* `Found` is `repr(C)` `{ user, row }` without a named padding field. With the padding field the error path
  splits its copy at +0x1c.

## Limits

* All type, field and function names are inferred. `Error`, `Deployer`, `Outcome`, `Outcomes` and `State` are
  layout stand-ins. Only the offsets, tags and texts above are evidence. The row lookup is an `extern "Rust"`
  declaration (the main crate cannot forbid unsafe code because of it). `support` forbids unsafe code.
* **Codegen units.** The body appears with codegen-units 14, 15, 17, 24 and 32. With 12, 13 and 16 it does not
  (1,155 B): the probe's few modules merge so that rayon's `Filter::drive_unindexed` and the callback get inlined.
  This is codegen-unit placement in a one-function probe, not a source difference. It does not establish the
  node crate's own setting. The packet pins 15. The table is in `offline.log`.
* Twins: none. Of the 18 #115 FDEs of exactly 1,070 bytes only 0x2c5f650 equals this body outside the 44 masked
  bytes (`offline.log`). The inventory lists a single direct-router caller.
* No gate changes. The `action-dispatch` identity gate stays false.

## Reproduce

```sh
python3 -B research/work-items/RE-010-node115-i3924-venue-deactivate/verify.py   # builds twice, checks, compares archives
python3 -m unittest tests.test_i3924_venue_deactivate_115
(cd research/work-items/RE-010-node115-i3924-venue-deactivate && sha256sum -c MANIFEST.sha256)
```
