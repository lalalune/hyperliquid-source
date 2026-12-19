# RE-007 #3920: the #115 RegisterAsset fee transfer 0x2a80930

- Component ID: `dex-registry` (RegisterAsset fee path; the spot ledger it
  writes is the `clearinghouse::spot_clearinghouse` model)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row (the transfer and all its
  callees run from the binary's bytes; `joined.py` also runs the handler
  around it). Rust: new `src/hl-node/src/register_asset_fee.rs`
  (`pay_registration_fee`), which agrees on all 48 transfer runs and on the
  16 joined handler runs.
- Scope included: the transfer `0x2a80930` (FDE to `0x2a80bb5`; one direct
  caller, the handler `0x2c46270` at `0x2c47148`, which round 9
  `RE-007-i3920-register-asset-charge` replaced by a stand-in) and everything it
  reaches: hold reservation `0x3bf4b00` (GOT `0x64e5af8`), SipHash-1-3 user hash
  `0x4717440`, table probe `0x3ee69c0`, token entry `0x3ccabb0` and its
  or_default `0x3f16820`; balance update `0x3bfa910` with the user entry
  or_default `0x4717fb0` and the IndexMap insert/grow it reaches;
  `token_fees_collected` entry `0x2dbaf90` and or_insert `0x24247b0`; token name
  `0x421b2e0` (GOT `0x64e5050`) with the alias lookup `0x3c087b0` (GOT
  `0x64e5a60`); event constructor `0x2bdd230`; event sink `0x3fbb2a0` (GOT
  `0x64e6ad0`).
- Excluded: the alias lookup with a non-empty map (spot meta `+0x48`; a hit
  formats the name through `alloc::fmt::format`, not run); the alert
  `0x4524e40` (GOT `0x64e4ea8`) body; the credit and entry_ntl branches of
  `0x3bfa910` (the transfer always passes debit 1 and r9 0); in the joined
  run, non-reserve (gas-priced) requests and BTreeMap-form spot maps.

## Question

What does RegisterAsset's transfer do to the spot ledger after a charge check
passed: which balance fields change, where does the price go, can it still
fail, what does it write into the context, and what event does it emit?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-register-asset-transfer/verify.py --check --self-test
python3 -B research/work-items/RE-007-i3920-register-asset-transfer/joined.py --check --self-test
(cd src/hl-node && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --lib register_asset_fee)
sh research/work-items/RE-007-i3920-register-asset-transfer/mutants.sh
```

`verify.py` checks 14 FDE extents, 5 GOT slots, 20 instruction sites, the
powers-of-ten table `0x7cab68` (10^0..10^18) and the empty control group
`0x450150`, then calls `0x2a80930` directly on 48 fixtures and compares with
[oracle.tsv](oracle.tsv). Python stand-ins: jemalloc entry points, libc
memcpy/memmove/memset/bcmp, the panic entry points and the alert `0x4524e40`
(arguments recorded, returns). The binary is never executed.

Fixture: exchange block with the spot ledger at `+0x80`; tokens Vec at
`+0xa8` (rows of 0x158: name String `+0x30`, sz `+0x48`, wei decimals
`+0x49`); empty alias IndexMap at `+0xd8`; user IndexMap at `+0x3f0`
`{cap, ptr, len, ctrl, mask, growth, items, k0, k1}`, entries of 0x70 (token
map `+0x00`, Vec `+0x20`, hash `+0x50`, key `+0x58`) with a hashbrown table
built from SipHash-1-3 (checked against `0x4717440`'s own result in every
stored row); `token_fees_collected` at `+0x5b0`; stamp at `+0x60`. Token maps
and the fee map are VecDeques (also wrapped) or BTreeMaps (leaf and
two-level). After every run the harness re-reads the user table (every slot,
h2 byte, growth_left, stored hash), requires all exchange bytes outside the two
maps, the token rows, payer, r8 block and charge block unchanged, the context
unchanged past `+0x10`, and every new allocation owned by the maps (no leak;
the event and users Vec are freed by `0x3fbb2a0`).

## Evidence

48 runs: 33 return `0x1a2`, 15 return `0x18f`; no panic.

| finding | rows |
| --- | --- |
| Success: `total -= price`, `hold` unchanged (the reservation adds the price, the debit takes it back), `entry_ntl` unchanged; `token_fees_collected[token] += price` | usdc-300, usdc-exact, hype-ntl-kept, btree-*, tree2-*, deque-ring, top, dec* |
| `0x18f`: `hold + price > total`, or wraps; payer has no row (price > 0); token >= token count (also with price 0) | usdc-over, hype-over, wrap, other-user-only, no-users-p1, token-out-of-range-p0/p1, grow-p1, nine-users-over |
| A failed reservation keeps the zero entry `0x3ccabb0`/`0x3f16820` created for a missing token | missing-token-p1, btree-missing |
| Price 0: no lookup; `0x3bfa910` creates the payer's row (growing the table: grow-p0) and a zero entry; the fee map gets a zero entry | no-users-p0, no-users-p0-token2, missing-token-p0, grow-p0, usdc-zero-price, hold-gt-total-p0 |
| Fee map saturates at `u64::MAX` and calls the alert with `0x6487460` | fees-saturate, fees-at-max |
| Context (r9): written only for reserve byte 0: word `+0` = 1, `+0x08` = price; not on failure; a null context is skipped | plain-ctx, plain-ctx-fail, plain-no-ctx, reserve-no-ctx |
| Event: users `[payer]`, tag `0x8000000000000013`, name = "USDC" for token 0 (even when the row says USDX), else the row's name (possibly empty); amount = `price as f64 / 10^wei_decimals`; stamp = exchange `+0x60`; then dropped by `0x3fbb2a0` | every 0x1a2 row; dec0/dec5/dec18/dec8-odd, empty-name |
| The hashed lookup finds the payer among 9 rows (16 buckets) and among 4 | nine-users, btree-* |

- Form: in all five BTreeMap-form maps here (3 to 5 entries) the map is in
  VecDeque form afterwards with the same entries, also after a failed
  reservation. The oracle records the form; the Rust model ignores it.
- Joined handler run (`joined.py`, [joined.tsv](joined.tsv)): the round-9
  harness (`RE-007-i3920-register-asset-charge`, imported unchanged) with its
  transfer stand-in removed and the spot ledger of this packet (real hashbrown
  table, so the charge check's lookup `0x4716cc0` also takes its hashed path
  for 2+ rows). 16 reserve requests on a fixed-price context: 8 return
  `0x1a2`, 7 `0x18f`, 1 `0xf0`; 9 reach the transfer. Per run the harness
  requires: no registry byte outside row 2 / state 2 changes, the record is
  appended before the transfer is called, exchange bytes outside the two maps
  are unchanged, the ledger is unchanged when the transfer is not reached, and
  no allocation leaks. Findings:
  - The charge check `0x3bf4fa0` runs first with the same price and token and
    no token bound. So the only transfer failure that can follow it is the
    token bound: a context token at or past the token count with price 0
    passes the charge check, the record is committed, and the handler returns
    the transfer's `0x18f` with the record kept and `n_reserve_deployments_used`
    unchanged (token-past-count-p0, ...-4rows).
  - On success the payer's total loses the price, `token_fees_collected` gains
    it (saturating, with the alert), and the counter goes up by one (one-row-*,
    four-rows-*, fees-saturate). Price 0 with no row creates the payer's row
    and a zero fee entry and still counts (no-rows-p0, p0-new-row).
  - Unaffordable requests stop at the charge check: no record, no ledger
    change (one-row-over, four-rows-over, four-rows-missing-token,
    token-past-count-p1, owner-pays-not). Two records: free, no transfer
    (free-2).
  - Target controls: the token bound removed (`0x3bf4b14`) panics in
    `0x421b2e0`'s token index; counter byte `1 -> 2` (`0x2c47156`) leaves the
    counter at 0; debit flag 1 -> 0 (`0x2a809cf`) writes outside the maps.

## Implementation and comparison

`pay_registration_fee` in `src/hl-node/src/register_asset_fee.rs` uses
`clearinghouse::spot_clearinghouse::{SpotClearinghouse, SpotBalance::apply_delta}`
and `dex_registry::registry::RegistrationContext`. The test
`registration_fee_transfer_matches_node115` rebuilds each oracle row (users,
fee map, tokens from the header line, context) and requires status, every
user's entries, the fee map, the context word and price, and the event's
users, name and amount bits to agree: 48/48. The test
`handler_with_the_real_transfer_matches_node115` replays `joined.tsv`: where
#115 reached the transfer, `pay_registration_fee` must give the handler's
status and the same rows and fees, and the counter must move by one exactly
on success; where it did not, `dex_registry::registry::registration_charge_affordable`
must refuse (or the request was free) and the counter is unchanged: 16/16.

Target corruption controls (`--self-test`), each changes its scenario:
`setbe -> setb` (`0x3bf4bd3`), token bound `jae -> jb` (`0x3bf4b14`),
context gate `jne -> je` (`0x2a8099d`), debit flag 1 -> 0 (`0x2a809cf`), fee
add of the price -> of the fee (`0x2a80a09`), wei decimals `+0x49 -> +0x48`
(`0x2a80ab0`), token-0 test forced (`0x421b368`). A changed oracle row is
detected.

Rust mutation controls (`mutants.sh`, temporary copies of src/hl-node, oracle
test only), each fails the replay: token bound `>=` -> `>`; price-0 shortcut
removed; missing entry not created; `<=` -> `<`; context for reserve 1;
entry_ntl tracking on; wrapping fee add; no USDC literal; sz instead of wei
decimals.

## Results and limitations

- Behavior: RegisterAsset's transfer is reproduced for the debit side, the
  fee destination (`token_fees_collected`), the context write and the event
  content, alone and inside the handler. hl-node gains
  `pay_registration_fee`; nothing calls it yet (the RegisterAsset action is
  not wired in hl-node).
- Not established: the alias-name branch of `0x421b2e0`; the alert body;
  whether a caller above the handler undoes the committed record when the
  handler returns `0x18f` from the transfer; the gas price `0x3be5790` behind
  a zero context byte (non-reserve requests).
- No byte window, no identity credit, no gate change.
- Next question: find the caller of the handler (dispatch arms `0x2c487aa` /
  `0x2c49135` in `0x2c47660`) and whether it rolls back the committed record
  on `0x18f`; then wire RegisterAsset into hl-node's block actions.
