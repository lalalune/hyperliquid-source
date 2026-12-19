# RE-004: Which #115 code writes ledger word `C`, and how does it move `U`?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `79cd8116af` at packet start.
- Claim status:
  - **observation**: instruction bytes, FDE extents, the slot callers of the writer, and every
    interpreted output in [cases.tsv](cases.tsv);
  - **inference**: the meaning "claim" (from the `claimRewards` dispatch in
    `../RE-010-claim-rewards-path-115`), and reading token bytes `+0x48`/`+0x49` as size decimals and
    wei decimals;
  - **unresolved**: listed under Results.
- Scope included: the open item of `../RE-004-i3913-perp-fill-trial-ledger` and
  `../RE-004-i3913-token-ledger-fields` ("word `C` (`+0x10`) still has no interpreted writer"): the
  claim writer `0x3c17fc0..0x3c18252` run whole on the per-user token ledger at user value `+0xa0`,
  and the Rust model `node115_fees::reward_claim` compared with it.
- Scope excluded: the callers that pay out the returned `(token, amount)` list
  (`0x2bfb830`, `0x54e2920`, `0x54e3030`; see `../RE-010-node115-claim-settlement`); the user map
  internals (hooked); the unwinding landing pad; byte identity (the writer and the iterator are
  already compared in `../RE-004-node115-reward-writer` and `../RE-004-node115-reward-rows`, which
  were static only).

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-reward-claim-emulation/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test reward_claim_emulation
(cd research/work-items/RE-004-i3913-reward-claim-emulation && sha256sum -c MANIFEST.sha256)
```

`verify.py` never executes the binary and takes under one second with the controls. It reuses the
ledger fixture (deque and height-1 B-tree builders, reader, allocator layout) of
`../RE-004-i3913-referral-ledger-writers/verify.py`. `--write` regenerates `cases.tsv`, which the
Rust test reads; without it the file must equal the regenerated text. [offline.log](offline.log)
holds both outputs and the Rust mutation results.

## Evidence

### 1. Static (5 FDEs, 27 instruction facts, 1 slot scan)

- FDEs: writer `0x3c17fc0..0x3c18252`, iterator `0x4506370..0x45065c0`, `0x3c49360..0x3c49433`,
  `0x4217e60..0x4217f8b`, `IndexMap::get` `0x4717930..0x4717a03`.
- The writer has no direct caller. Its only relative slot is `0x64e7a18`, called from `0x2bfb874`
  (FDE `0x2bfb830`), `0x54e2966` (FDE `0x54e2920`) and `0x54e3076` (FDE `0x54e3030`, the
  `claimRewards` handler of `../RE-010-claim-rewards-path-115`).
- Arguments: `rdi` the 0x20-byte result, `rsi` the fee state (user map at `+0xb0`, `0x3c17fd6`),
  `rdx` the 20-byte user, `rcx` the token context (`+0x20` records of 0x158 bytes, `+0x28` count).
- The ledger is user value `+0xa0` (`0x3c18005`): the user field serialized as `T`, which the fee
  writers `0x3c1a3f0`/`0x3c1a250` fill (`0x3c1a4aa`, `0x3c1a315`). For each row the iterator returns, `U` = cell `+8` (`0x3c18104`); a
  zero `U` is skipped (`0x3c1810b`). Otherwise the floor is
  `0x4217e60(1e8, token, 0x3c49360(ctx, token), 0, ctx)` (`0x3c18118..0x3c18130`), i.e.
  `floor(1e8 * 10^(w_k - d_k) / 10^(w_0 - d_k))` with `d`/`w` the token bytes `+0x48`/`+0x49`
  (`0x3c4937b..0x3c49386`, `0x4217e81..0x4217e86`) and a u128 quotient whose high word must be 0.
  `setae` and the fit bit (`0x3c18138`, `0x3c1813b`) gate `U = 0` (`0x3c18147`) and
  `C = C + U` (`0x3c18150..0x3c1815d`, saturating with a report on carry, `0x3c1819b`), and the pair
  (token, old `U`) is appended (`0x3c18185`, `0x3c18189`). Result `0x1a2` with the vector, else
  `0xab` if some `U` was nonzero (`0x3c1813d`), else `0xaa` (also for a missing user, `0x3c18046`).

### 2. Interpreted (19 cases, [cases.tsv](cases.tsv))

Each case runs `0x3c17fc0` from entry to return.

- **Target code:** the writer, the iterator `0x4506370`, `0x3c49360` (through slot `0x64e7168`),
  `0x4217e60`, the u128 quotient `0x63efec0` (slot `0x64dfaf8`), the vector growth `0x43bbbf0`
  (slot `0x64e64d8`) and `0x43bd550`: 7 functions, 494 distinct instructions (154 of the writer's
  169). The 15 writer instructions not run are the vector free on a non-`0x1a2` result
  (`0x3c18207..0x3c18212`; unreachable on these paths because the vector allocates only when a row
  is appended, and an append always makes the result `0x1a2`) and the unwinding pad
  `0x3c1822a..0x3c1824d`.
- **Hooked:** the user lookup `0x4717930` (argument-checked: state `+0xb0` and the 20-byte key;
  returns the fixture user value or none), the allocator slots `0x64df480`/`0x64df4a0`/`0x64df588`
  (bump allocator; every block except the returned vector must be freed), the report slot
  `0x64e4ea8` (logged) and the panic slots including `0x64df830`/`0x64df848` (stop the case and keep
  the memory written before).

Cases: missing user; empty ledger; all `U` zero; dust only; `U` exactly at the floor; a mixed deque;
a wrapped deque (head 3 of capacity 4); a floor that does not fit u64 (token `8:27`, floor 1e27);
floors 1e5, 1e18, 1e6 and 1e19 for four token shapes and one unit below each; `C` saturating twice;
twelve claims (the result vector grows 4 -> 8 -> 16); B-trees of 23 and 35 rows (ascending key
order, separators included); a nonzero `U` on a token past the list (panic after an earlier
claim, which stays); a zero `U` on such a token (skipped before any lookup); a negative exponent
(`0x64df848`) and exponents of 20 in the numerator and the denominator (`0x64df830`).

Every case equals the independent model in `verify.py` in the result tag, the claim list in order,
all six words of every ledger row (`V`, `r`, `F`, `T` untouched), the ledger shape and the report
Locations. Results: 10 `0x1a2` (56 claims), 2 `0xab`, 3 `0xaa`, 4 panics.

Controls: each of 10 one-byte mutations changes the outputs: `U` read from word 2 (`0x3c18107`),
`setae` -> `seta` (`0x3c18139`), word 3 cleared instead of `U` (`0x3c1814b`), `C` read from word 3
(`0x3c18154`), the sum stored to word 4 (`0x3c18161`), numerator 1e8 + 1 (`0x3c1811f`), the zero-`U`
skip inverted (`0x3c1810b`), the carry test inverted (`0x3c1815b`), the denominator from token 0's
byte `+0x48` (`0x3c4937e`) and a zero numerator exponent (`0x4217e85`).

## Implementation and comparison

- `src/node115-fees/src/reward_claim.rs` (existing, byte-compared by
  `../RE-004-node115-reward-writer`) and `reward_rows.rs` are unchanged.
- New test `src/node115-fees/tests/reward_claim_emulation.rs`:
  - `claim_rewards_replays_the_interpreted_writer`: builds `Tracker`/`User`/`Ledger` (deque in
    stored order or B-tree) and `Prices` from each row and reproduces all 19 cases: result, claim
    list, and `U`/`C` of every row, including the rows written before the 4 panics (no rollback).
    The other four words are private in `reward_rows::TokenRewards` and are not compared in Rust.
  - `every_claim_moves_u_into_c_once`: for every paid case, each claimed row ends with `U = 0` and
    `C = C + U` (saturating); a second claim returns `Dust` when a nonzero `U` remains, else
    `Empty`.
- Rust mutation controls (each applied to `reward_claim.rs`, test rerun, file restored with
  `git checkout`): `>=` -> `>`, `U` not cleared, `C` wrapping, the denominator from the token's own
  width, the result amount = the new `C`, dust/empty swapped, floor 1e8 + 1, zero `U` not skipped:
  8/8 fail the tests.
- The same semantics on the ledger that the fill and the daily settlement write (second commit):
  `fill_settlement::claim_floor` and `FeeUsers::claim_rewards` (returns `reward_claim::Claims`, or
  `ClaimFault` for the four panic paths with earlier rows kept; a missing user is `Empty` without an
  insertion), and `token_settlement::TokenStates::iter_mut` (deque from its head, tree ascending).
  Existing APIs are unchanged. Two more tests in the same file:
  - `fee_users_claim_replays_every_word_and_report`: all 19 cases on `FeeUsers`, comparing the
    result, the claim list, all six words of every row (the untouched words are the fixture's
    `filler` values), the number of overflow reports, and that an unrelated user stays untouched;
  - `trial_surcharge_reaches_c_through_the_daily_record_and_the_claim`: a perp fill with trial
    surcharge 500,000 puts 50,000,000 in `T` (`settle_perp_fill`), a tag-1 record moves it to `U`
    (`apply_batch`), a claim at floor 1e8 (token bytes `8:8`) returns `Dust`, a second day brings
    `U` to 100,000,000 and the claim moves it to `C` (`Paid([(0, 100000000)])`), then `Empty`.
- Mutation controls of the new code (each applied, test rerun, file restored): `>=` -> `>`, `U` not
  cleared, `C` wrapping without a report, the divisor from the token's own width, no dust flag, the
  fit check dropped, tree rows descending: 7/7 fail the tests.

## Results and limitations

| Measure | Value |
| --- | --- |
| Static | 5 FDE extents, 27 instruction facts, 1 slot with 3 call sites |
| Cases | 19 (15 return, 4 panics), 56 claims |
| Target code run | 7 functions, 494 distinct instructions (writer 154 / 169) |
| Model agreement | 19 / 19 (Python), 19 / 19 (Rust `reward_claim`), 19 / 19 (Rust `FeeUsers`, six words and reports) |
| Controls | 10 / 10 target mutations, 8 / 8 + 7 / 7 Rust mutations |
| outputs SHA-256 | `bdd6f2ad42d1f2804ed983657e7a1f80adb8b62a8d3ff814135ec29f39f941e9` |
| `cases.tsv` SHA-256 | `56e1ff25357eea0280ce7dfd645e3c5afe64e49c7934116d3508dad595dfab8c` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Answer: word `C` (`+0x10`) of the token ledger is the cumulative claimed amount. The claim writer
`0x3c17fc0`, reached only through slot `0x64e7a18`, moves each row's `U` (`+8`) into `C` when `U` is at
least `floor(1e8 * 10^(w_k - d_k) / 10^(w_0 - d_k))` and that floor fits u64, and returns the moved
`(token, amount)` pairs for payment. Combined with the earlier packets, `U` is credited by
`0x3c1a250` (referrer and builder shares of a fill) and by the tag-1 daily settlement (a held trial
surcharge), and leaves through this writer into `C`. The Rust model `reward_claim` agrees with the
interpreted writer on all 19 cases, and `FeeUsers::claim_rewards` applies the same writer to the
ledger of `settle_perp_fill` and `apply_batch`, so `node115-fees` now carries a trial surcharge from
`T` to `U` to `C`.

Unresolved:

- Whether any other function writes `C`: not searched beyond this writer.
- The three callers through `0x64e7a18` (payment of the returned list) are not run here.
- The meaning of token bytes `+0x48`/`+0x49` is inferred from their use as decimal exponents.
