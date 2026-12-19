# RE-007 #3920: the #115 RegisterAsset handler 0x2c46270 on the Existing route

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row and control (the handler
  and every function it reaches were run from the binary's bytes, up to the
  charge boundary below). Rust: new `AssetRegistration::existing_registration_fee`,
  `check_reserve_deployment`, `reserve_deployment_allowance`,
  `RegistrationFee`, `FREE_ASSET_COUNT` and two `RegistryError` variants in
  `src/dex-registry/src/registry.rs`; the replay composes them with the
  existing `check_helper_prefix`, `pdi_by_name`, `check_registration_stake`
  and `register_after_stake` and agrees on all 41 handler runs and 1,482
  reserve checks.
- Scope included: `0x2c46270` (FDE to `0x2c472b3`) called at its first
  instruction with schema word `1 << 63` (Existing route), to its `ret`:
  name bound `0x2c46298`, `R9` bound `0x2c462ca`, name lookup `0x446af70`
  (GOT `0x64e6a68`), record-count test `0x2c463ae`, reserve check
  `0x45294a0` (GOT `0x64e7c50`, FDE to `0x45295a4`), fee helper
  `0x2c4e2c0` (FDE to `0x2c4e548`), stake gate `0x2c59480` with selector 4
  (FDE to `0x2c5995b`; requirement collector `0x235a050`, stake lookup
  `0x3c3bf50` through GOT `0x64e7b50`), second lookup and owner compare
  `0x2c46531..0x2c465db`, asset step `0x38b3f90`, commit `0x38b4550`, the
  `bpl == 2` success return and the cleanup of the name and asset buffers.
  `0x45294a0` is also run alone on 1,482 `(records, used, Main)` inputs.
- Excluded (boundary): the charge path. Calls reaching the gas price
  `0x3be5790` (GOT `0x64e6ac8`) or the charge `0x3bf4fa0` (GOT `0x64e64a0`)
  stop the run (`boundary` column, with byte `+0x2c` of the fee helper's
  argument as `reserve=`). The tail after a charged commit (`0x2c47087`:
  `0x421dc00`, `0x2a80930`, and with `reserve` the `+0x448` increment through
  `0x446b3f0`) is therefore not run. The PrepareNew route of the handler
  (round 6 ran its callees, not the handler) and the stake amount semantics
  (`src/exchange/src/stake_requirement.rs`) are not re-derived here.

## Question

What does the handler itself do on a RegisterAsset for an existing DEX:
which checks run in which order, when does the request pay, and which
registry bytes change?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-register-asset-handler/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test register_asset_handler_emulated)
sh research/work-items/RE-007-i3920-register-asset-handler/mutants.sh
```

`verify.py` checks the FDE extents, eight GOT slots, ten instruction sites
and the two reserve messages, then runs the scenarios and the reserve grid
and compares them with [oracle.tsv](oracle.tsv). Harness: the round-7
machine (`RE-007-i3920-dex-existing-asset-route/verify.py`, imported
unchanged) with its two vector headers moved to their real exchange offsets
`+0x7c0` / `+0x3ac0` inside a zeroed 0x8000-byte exchange block. Each
scenario commits row 2 (`xyz`, owner `0x5d..`, coin `xyz:TEST`) through
the round-6 PrepareNew chain, adds `pre` records through round-7 Existing
steps, sets row `+0x448` (`n_reserve_deployments_used`) to `used`, then
calls the handler with RDX caller, RCX owner, R8/R9 the action words
`+0x90`/`+0x98`, exchange `+0x3a40` tag (`2` = absent context) and, when
`stake` is given, one staking ring entry at exchange `+0xd88 +0x228`.
Only the jemalloc entry points and libc memcpy/memmove/memset/bcmp are
Python stubs; the binary is never executed.

Per run it requires: no byte of the exchange block, the staking entry, or
any row/state other than row 2 / state 2 changes; on a rejection or at the
charge boundary row 2 / state 2 are unchanged too, the name and asset
buffers are freed (or owned by the returned record), and every new
allocation is freed or owned by the record; on success one record, lane and
state entry are appended to row 2 / state 2 only, the name buffer is freed
and every new allocation is reachable from row 2 / state 2.

## Evidence

41 handler runs (oracle rows; `reached` lists the checkpoints the run
entered):

| result | runs | cause |
| --- | --- | --- |
| `0x1a2` | 11 | owner, delegate (`RDX` 0x77.., `RCX` owner) or zero caller; 1 or 2 records, or any count for the zero caller |
| boundary `price reserve=0/1` | 7 | 3+ records, nonzero caller, context present |
| boundary `charge reserve=1` | 1 | reserve request with context tag 1 |
| `0x11a` | 3 | stake below the requirement (`req=100000`, kind 0): 99,999, none, entry under another address |
| `0x190` | 2 | nonzero caller, context tag 2, with 1 and with 3 records |
| `0xf0` | 6 | two reserve messages (below), `Too many assets in perp dex` |
| `0xf4` | 3 | `RCX` not the row owner; `RCX` zero; empty name (Main) |
| `0x156` | 4 | name miss (`abc`, `XYZ`, 100 x `x`); coin without the `xyz:` prefix (asset step) |
| `0x158`, `0x154`, `0x3e` | 4 | name of 101 bytes (also before the bound); `R9 = 0x0ccccccccccccccc` with `R8` bit 0; duplicate coin |

Findings:

- Order on the Existing route: name length (`0x158`), `R9` bound (`0x154`),
  lookup (`0x156`), reserve check, fee helper (`0x190` or the charge path),
  stake gate (`0x11a`), second lookup and owner check (`0xf4`), asset
  step, commit. The fee helper runs before the stake gate, so an unpaid
  request never reaches the stake lookup.
- Free registrations: an Existing row with fewer than 3 records
  (`cmpq $3, 0x10(%rsi)` at `0x2c463ae`) passes the fee helper with byte 2
  and the handler returns `0x1a2` right after the commit. From the third
  record on, a nonzero caller takes the charge path.
- The absent-context rejection `0x190` (`0x2c4e310`) applies to the
  Existing route as well, for any record count; only the zero caller skips
  it. `check_helper_prefix` keeps modelling the PrepareNew side of this
  check; the Existing side is in `existing_registration_fee`.
- Reserve deployments: `R8` bit 0 with `R9 == 0` is a reserve request
  (`0x2c46319..0x2c46320`). With 3+ records it first runs `0x45294a0`, even
  for the zero caller and before the context check: Main is refused with
  `0xf0` "reserve deployments not available for main dex" (46 bytes,
  `.rodata 0x7d3c12`); a HIP-3 row is refused with `0xf0` "no reserve
  deployments remaining" (32 bytes, `0x458640`) when `used >= 7 + ((records
  - used) - 3) / 5`, both subtractions saturating at 0 (`0x4529501..0x4529535`).
  The grid (64 x 20 small values, 14 x 14 edge values up to `2^64 - 1`, six
  Main rows) gives 765 accepted and 717 refused, all matching this formula.
  A reserve request with context tag 1 skips the price call and goes to the
  charge `0x3bf4fa0` directly (`0x2c4e341`).
- Stake gate on this route: selector 4 adds no new DEX to the requirement;
  the deployer's one kind-0 DEX requires 100,000 (equal to
  `STAKE_REQUIREMENT_TABLE[0][0]` in `src/exchange`), and equality passes.
  A zero `RCX` skips the gate.
- `n_reserve_deployments_used` (row `+0x448`) is not changed on any run
  here; the increment is in the charged tail, outside the boundary.

## Implementation and comparison

`existing_registration_fee(metadata, records, word_90, word_98, tag)`
returns `Exempt`, `Charge { reserve, priced }` or the reserve / `0x190`
errors in the binary's order. `tests/register_asset_handler_emulated.rs`
rebuilds each scenario (PrepareNew, `pre` Existing steps, `used`), then runs
`check_helper_prefix`, `pdi_by_name`, `existing_registration_fee`,
`check_registration_stake` (callback: fixture stake vs the run's recorded
`req=`, the gate's own comparison at `0x2c598dc`; selector must be 4) and
`register_after_stake`. It checks status, `0xf0` messages, the boundary
label, that the stake gate ran exactly when the run reached it, the record
count and new record, that only slot 2 changes on success and nothing on a
rejection, and `n_reserve_deployments_used`. 41/41 runs and 1,482/1,482
reserve checks agree.

Target corruption controls (`--self-test`): record-count cutoff `3 -> 2`
(`0x2c463b2`), context tag `2 -> 3` (`0x2c463e8`), stake selector `4 -> 0`
(`0x2c46518`), success byte `2 -> 1` (`0x2c46e36`), allowance `+7 -> +8`
(`0x4529531`) and `-3 -> -2` (`0x4529518`); each changes its scenario. A
changed oracle row is detected.

Rust mutation controls (`mutants.sh`, temporary copies only), each fails
the replay: `FREE_ASSET_COUNT` 3 -> 2; allowance `7 -> 8`; `- 3 -> - 2`;
`>=` -> `>`; reserve check skipped for the zero caller; context check only
below 3 records; `priced` always true; reserve request without the bit-0
mask.

## Results and limitations

- Behavior: the Existing route of RegisterAsset is reproduced from the
  handler's entry to its return for every path that does not pay; the Rust
  model now has the record-count exemption, the Existing-route `0x190` and
  the reserve-deployment check.
- Not established: the charge path (gas price `0x3be5790`, charge
  `0x3bf4fa0`, the charged tail with the `+0x448` increment), the meaning
  of the context tags 0/1 beyond the branch at `0x2c4e341`, the action
  field names behind `R8`/`R9`, and the PrepareNew route through the handler.
- No byte window, no identity credit, no gate change.
- Next question: the charged tail. Build a context fixture for `0x3be5790`
  (tag 0) or a fixed price (tag 1, `+0x8`/`+0x30`), run `0x3bf4fa0` on a
  balance fixture at exchange `+0x80`, and check the `+0x448` increment.
