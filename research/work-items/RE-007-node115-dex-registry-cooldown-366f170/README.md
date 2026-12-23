# RE-007 · dex_registry per-user cooldown check at 0x366f170

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #3915 (orderbook part p02 list).

## Result

| FDE | Component | Bytes | Raw equal | Outside relocations |
|---|---|---:|---:|---:|
| `0x366f170..0x366f430` | dex-registry | 704 | 669/704 | 668/668 (36 B in relocation fields) |

The rustc 1.95.0 cargo build in [probe/](probe/) (opt-level 3, overflow checks, 16 codegen units,
ThinLTO, vendored chrono 0.4.38) emits a 704-byte `l1::dexreg_cooldown` whose bytes equal the target
outside its object relocations. [rebuild.py](rebuild.py) compiles it with `-C save-temps`, takes the
post-LTO object symbol and its RELA fields, and checks them against the target FDE.
[offline.log](offline.log) holds the commands and their output. No gate changes.

## Observations (target)

* Single FDE `0x366f170..0x366f430`. No direct caller. `.rela.dyn` has one RELATIVE slot,
  `0x64e79b0`, whose value is the function. It is called through that slot at `0x2bf1fd7`,
  `0x54cdb0f` and `0x54ce71f`, inside three functions that the owner table assigns to the
  dex-registry lead. So the window is filed under `dex-registry`, not orderbook.
* Arguments: RDI result, RSI owner (map at +0x20), RDX `&NaiveDateTime` now, RCX `&[u8; 20]` user.
* The map is the node115-base `L1Map`: the VecDeque capacity at +0x20 is tested for i64::MIN (Large).
  Small calls the registered `VecDeque::binary_search_by` at `0x4552ba0` and reads the 12-byte value at row
  +0x14 (rows are 32 bytes). Large walks the B-tree inline with 20-byte `memcmp` keys.
* On a hit: `movsd` of binary64 2.5 from `0x459530`, call of the shared conversion `0x15ed960` through GOT
  `0x64e0f70`, nanoseconds capped at i64::MAX, chrono `NaiveTime::overflowing_add_signed` (`0x162a9a0`) and
  `NaiveDate::add_days` (`0x16290d0`). On overflow the three fields are loaded from `NaiveDateTime::MAX`
  at `0x4679d0` (date `0x7fffd6de`, 86399 s, 999999999 ns). If that time is later than now the result tag is
  0x7c, otherwise 0x1a2 (the `Ok(())` niche of the u16-tagged L1 error). A miss returns 0x1a2.

## Source and inferences

[probe/l1/src/lib.rs](probe/l1/src/lib.rs) holds the function. [probe/support/src/lib.rs](probe/support/src/lib.rs)
holds copies of `L1Map::get` (src/node115-base/src/l1_map.rs), `duration_from_seconds`
(src/node115-base/src/cadence.rs) and the cross-crate `saturating_add` of
[RE-007-node115-dex-registry-time-gate](../RE-007-node115-dex-registry-time-gate/). Names, the owner struct and
the error variants other than 0x7c and the 0x1a2 niche are inventions. That the map stores the time of a
user last action, and that 0x7c means too soon, are inferences from the shape only.

Three placements decide the bytes:

1. `L1Map` is defined in a crate other than the caller. With the map in the calling crate
   (`--cfg local_map`) the function is 709 bytes.
2. `saturating_add` is also in another crate, so ThinLTO inlines chrono late and the MAX fallback stays
   three memory operands. A local copy (`--cfg local_helper`) gives 673 bytes.
3. The function itself is in a library crate (`l1`) separate from the driver binary. This was found while
   exploring and has no committed control.

The two `--cfg` builds are negative controls in `rebuild.py --source-negatives`; both lengths are in the log.
`rebuild.py --self-test` also runs six corruption controls on the committed bodies.

## Replay

```sh
cd research/work-items/RE-007-node115-dex-registry-cooldown-366f170
python3 rebuild.py --verify-only --self-test
python3 rebuild.py --self-test --source-negatives
cd ../../.. && python3 tools/run_tests.py --only tests/test_dex_registry_cooldown_366f170_115.py
```
