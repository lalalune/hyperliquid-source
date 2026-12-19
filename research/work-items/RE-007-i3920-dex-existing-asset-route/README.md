# RE-007 #3920: the #115 Existing route of RegisterAsset, and the per-DEX asset limit

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row and control (the asset
  step, the commit and every function they reach were run from the binary's
  bytes). Validation of existing Rust: the `Existing` branch of
  `DexRegistry::register_after_stake` (with `route_asset_registration`,
  `AssetRequest::indexed_step` and `Clearinghouse::check_asset`) replays all
  397 Existing steps. No source change.
- Scope included: the `Existing` route of `0x2c46270` (FDE to `0x2c472b3`)
  from the route it builds to the commit's return:
  - route construction, bytes checked by `verify.py`: `0x2c46baa` reads the
    found row's `+0x50` word; `0x2c46c0f` compares the request's schema word
    with `1 << 63`; `0x2c46c14..0x2c46c30` store the route
    `(1, row +0x50, &{exchange +0x3ac0, exchange +0x7c0})` and jump to the
    same asset-step call as the PrepareNew route (`0x2c46d65..0x2c46dc7`);
  - asset step `0x38b3f90` (GOT `0x64e7c38`, FDE to `0x38b4546`) with
    selector 1, through admission `0x447d760`, apply `0x446bf60`, metadata
    `0x3c42130`, entry push `0x3f10940`/`0x38cca40` and their callees;
  - commit `0x38b4550` (GOT `0x64e7c48`) with the words the step returns.
- Excluded: the name lookup `0x446af70` and owner comparison before the
  route (modelled by `resolve_registration_owner`, not re-run here); the
  tail of `0x2c46270` after the commit; `R8D != 0`; the Main row (the caller
  rejects it with `0xf4` at `0x2c465e1` before the step); the decimal parser
  itself.

## Question

Round 6 ran only the PrepareNew route. On the Existing route (a RegisterAsset
for a DEX that already exists), which bytes of the registry change, and does
the per-DEX asset limit hold for a row that already has assets?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-dex-existing-asset-route/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test dex_existing_asset_route_emulated)
sh research/work-items/RE-007-i3920-dex-existing-asset-route/mutants.sh
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`), the FDE
extents, the GOT slots, the route-construction bytes in `0x2c46270` and the
limit table, then runs 14 scenarios and compares them with
[oracle.tsv](oracle.tsv) (`--write` regenerates it). The binary is never
executed. Only the jemalloc entry points and libc memcpy/memmove/memset/bcmp
are Python stubs; the allocator stub checks every free against its size.
Output: [offline.log](offline.log).

Harness: the round-6 machine (`RE-007-i3920-dex-registration-commit/verify.py`,
imported unchanged). Each scenario first runs the PrepareNew chain, so row
`n` is a committed row built by #115 code (step 0 in `oracle.tsv`), and
checks that its `+0x50` word equals `n`. Each later step then:

- hands over fresh heap Strings for the coin and price (as the action decoder
  would) and fills the 0x70-byte result with `0xcd` (`w8=unwritten` would
  mark a word the step does not write; none occurs);
- runs `0x38b3f90` with route `(1, row +0x50, &{states, rows})` and the
  round-6 `RDX`/`RCX`/`R9` arguments (`exchange +0xb9a` is the `kind` column);
- on `0x1a2`, runs `0x38b4550` with the three returned words.

Per step it requires: no byte outside row `n` and state `n` changes (every
other row and state, the Main records, schemas, exchange block, name and
collateral stores, vector headers); on a rejection, row `n` and state `n` are
byte-identical too, the coin and price buffers are freed, and every new
allocation is freed or owned by the returned error record (or the `.data`
`Once` table); on acceptance, every freed buffer was owned by row/state `n`
(vector growth) or was the coin/price, every new allocation is reachable from
row/state `n`, the record, oracle-lane and entry vectors gain exactly one
item each (earlier items unchanged), no tracked key is lost, and the commit
returns `(0x1a2, n)` while changing nothing and freeing nothing.

## Evidence

All 397 Existing steps (14 scenarios):

| result | stage | steps | cause |
| --- | --- | --- | --- |
| `0x1a2` | apply | 372 | accepted: row `n` and state `n` changed, nothing else |
| `0xf0` | check | 8 | `Too many assets in perp dex` (27-byte message) |
| `0xf0` | check | 2 | `cross margin not supported` (`exchange +0x42ae` set, `+0x34` 0) |
| `0xf0` | check | 2 | suffix case / suffix length messages |
| `0x3e` | apply | 4 | coin already a record of the row (the record name `String` is the payload) |
| `0x156` | check | 1 | coin without the `xyz:` prefix |
| `0x158` | check, apply | 2 | coin over 100 bytes; price over 100 bytes |
| `0x68` | check | 1 | `ss` present and the suffix is not a Main record |
| `0x41`, `0x16a`, `0xb0` | apply | 3 | szDecimals 7; margin table 51; price `abc` |
| `0x152` | apply | 2 | price `-1`; price `0.5` at szDecimals 6 (scales to 0, record rolled back) |

Findings:

- Existing route effect: the accepted step edits row `n` and state `n` in
  place: one 0x20-byte record (`xyz:<coin>`, margin table, `+0x34`,
  szDecimals), one oracle-lane triple, one 0x120-byte state entry (`+0x108`
  price, `+0x110` asset id, `+0x118` 0), the asset id added to the row's
  tracked set, and with `ss` present the `+0x428` map gains `id -> Main
  index`. The asset id is `10000 * n + (records before the step)`
  (`pdi-40`: `0x61a81`). The selector-1 commit returns `n` and touches
  nothing. Rejected steps change no registry byte and leak nothing, including
  the `0x152` rollback after the record was pushed.
- Per-DEX asset limit: `0x447d7a0` compares the row's record count with
  `u64[4]` at `.rodata 0x4575a0` = `{15, 100, 100, 150}` indexed by
  `exchange +0xb9a`. With kind 0, 1, 2, 3 the row accepts exactly 15, 100,
  100, 150 assets (creation + 14/99/99/149 Existing steps); the next two
  steps are rejected with `Too many assets in perp dex` before any coin check
  (`xyz:OVER2` with price `abc` also gives the limit error, not `0xb0`).
- Duplicate coin: a second registration of a coin already in the row
  (`xyz:TEST` from the creation, or one added on the Existing route) is
  `0x3e` from `0x3c42130`, after the admission checks; with `ss` present the
  `ss` lookup runs first (`ss` step 3 owns the 3-byte suffix copy too).
- Bounds (not reachable through `0x2c46270`, which reads the index from a
  live row): an index at or past the 0x510-byte vector length is
  `Result::unwrap()` on `Err(0x156)` at `0x38b4417` with Location
  `l1/src/dex_registry/clearinghouses.rs:11` (`0x648b990`); a 0x200-byte
  vector one shorter passes admission and panics at `0x38b4473` with
  `l1/src/dex_registry/perp_dex.rs:34` (`0x6483e20`). The panic Locations
  thus name `clearinghouses.rs` for the 0x510-byte vector (`exchange +0x7c0`)
  and `perp_dex.rs` for the 0x200-byte one (`exchange +0x3ac0`), and the
  0x510-byte index is checked first (inference from the Location strings;
  the earlier packets' "rows"/"states" labels are kept in the harness). The
  Rust model returns `UnknownPdi` here instead of panicking; both are
  outside what the caller can produce.

## Implementation and comparison

No source change. `tests/dex_existing_asset_route_emulated.rs` rebuilds each
scenario's registry, runs step 0 through the PrepareNew route, then each
later step through `route_asset_registration("xyz", 1 << 63, deployer)` and
`register_after_stake`. For every step it checks status, stage, the `0xf0`
message, the commit index, the record count, the new record, lane, state
entry and tracked key, the `ss` map, that no other slot changes, and that a
rejected step leaves the target slot unchanged. 397/397 agree. The decimal
parser stand-in is the round-6 one (plain decimals only); it decides only the
price parse, not the limit, duplicate or routing results.

Target corruption controls (`--self-test`): the limit comparison `jae -> ja`
at `0x447d7a4` (the 16th asset of kind 0 is accepted); the clearinghouse row
stride `0x510 -> 0x500` at `0x38b40ac` (a byte outside row `n` changes); the
perp-dex index shift `shl 9 -> shl 8` at `0x38b40f6` (wrong entry vector);
the selector test `je -> jne` at `0x38b4083`. A changed oracle row is
detected.

Rust mutation controls (`mutants.sh`, temporary copies only), each fails the
replay: limit table `15 -> 16`; `150 -> 149`; `count >= limit` -> `>`; the
duplicate-name check removed; the `0x152` rollback `pop` removed; the
Existing branch applying to `pdi - 1`.

## Results and limitations

- Behavior: on the Existing route the only registry change is the target
  row and its 0x200-byte state, edited in place; rejections and the commit
  change nothing. The per-DEX limit is 15/100/100/150 by `exchange +0xb9a`,
  checked before every other asset check. The existing Rust model agrees on
  all 397 steps.
- Not established: the name lookup and owner check before the route (not
  re-run here), the tail of `0x2c46270` after the commit, `R8D != 0`, the
  decimal parser, the payload words of non-`0xf0` rejections beyond what
  `oracle.tsv` records.
- No byte window, no identity credit, no gate change.
- Next question: run `0x2c46270` itself (name lookup `0x446af70`, owner
  compare `0x2c4656b`, both routes and the tail `0x421dc00`/`0x2a80930`/
  `0x446b3f0`) on the same harness, and compare its outcome codes with
  `route_asset_registration`/`resolve_registration_owner`.
