# RE-007 #3920: the #115 RegisterAsset charge check 0x3bf4fa0 and the reserve counter

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row up to the transfer call;
  rows with `mode` `ok` / `fail` are conditional on a stand-in for the
  transfer 0x2a80930 (below). Rust: new `RegistrationContext`,
  `RegistrationFee::fixed_charge`, `registration_charge_affordable`,
  `note_reserve_deployment` and the errors `RegistrationPriceClosed` (0x18c)
  and `RegistrationChargeUnaffordable` (0x18f) in
  `src/dex-registry/src/registry.rs`. The replay agrees on all 46 runs.
- Scope included: the round-8 harness
  (`RE-007-i3920-register-asset-handler`, imported unchanged) with the charge
  path run instead of stopped: fee helper `0x2c4e2c0` (FDE to `0x2c4e548`),
  gas price `0x3be5790` (FDE to `0x3be59f9`) as far as its first-byte test,
  charge check `0x3bf4fa0` (FDE to `0x3bf511a`) with the spot user lookup
  `0x4716cc0` (FDE to `0x4716d8d`), the lazy default row `0x64fd958` (built
  by its constructor `0x3d25c00`, FDE to `0x3d25c32`), the deque search
  `0x45584b0` (FDE to `0x45585d1`) and the inline BTreeMap walk; then the
  stake gate, second lookup, asset step and commit as in round 8; and, after
  the transfer stand-in, the handler's tail `0x2c4714d..0x2c4719f` with the
  row lookup `0x446b3f0` (GOT `0x64e6ad8`, FDE to `0x446b461`).
- Excluded: the transfer `0x2a80930` (FDE to `0x2a80bb5`) itself; the gas
  price's time/price helpers behind a zero first byte (`0x3be57bc`, still a
  `price` boundary); `0x421dc00` (only when exchange dword `+0` is 1; the
  fixture keeps 0 and a call would halt); spot maps with two or more rows
  (hashed index `0x4717440` / `0x3ee69c0`).

## Question

On the Existing route, what does the handler charge a reserve request on a
fixed-price context, against which balance, and what changes after the
charge: which registry bytes, and when does `n_reserve_deployments_used`
move?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-register-asset-charge/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test register_asset_charge_emulated)
sh research/work-items/RE-007-i3920-register-asset-charge/mutants.sh
```

`verify.py` checks ten FDE extents, four GOT slots, 23 instruction sites and
the `.data` Once state, then runs the 46 scenarios and compares them with
[oracle.tsv](oracle.tsv). Only the jemalloc entry points, libc
memcpy/memmove/memset/bcmp and the transfer `0x2a80930` are Python
stand-ins; the binary is never executed. The lazy default row is the
constructor's own output (`0 8 0 0 0 8 0 0 0 0`, oracle header); the std
Once state `0x64fd9a8` holds 3 (incomplete) in `.data` and is modelled as
completed (0), so the Once call `0x64df9f0` -> `0x5c87d50` is not run.

Fixtures (exchange block as in round 8): context dword tag at `+0x3a40`,
fixed price `+0x3a48`, token `+0x3a70`; spot user map header at exchange
`+0x80 +0x370` = `+0x3f0` `{cap, ptr, len}` with 0 or 1 rows of 0x70 bytes
(address key at row `+0x58`). A row's token map at row `+0` is either a
VecDeque `{cap, ptr, head, len}` of 32-byte `(token, total, hold, 0)`
elements (tested with a wrapped ring: cap 4, head 3) or a BTreeMap
`{1 << 63, root, height, len}` (keys at node `+0x08`, 24-byte values at
`+0x60`, len u16 `+0x16a`, edges `+0x170`; leaf and height-1 trees).

The transfer stand-in records its arguments (price and token at `[rcx]`,
`[rcx+8]`, reserve byte `[rcx+0x10]`, payer at `rdx`, `r9` = context,
`r8` = 32 zero bytes, stack fn `0x2bdd230`) and then, per scenario, stops
(`stop`), writes `0x1a2` (`ok`) or writes `0x18f` (`fail`).

Per run it requires: the exchange block, staking entry and spot fixture
are unchanged (the charge check writes nothing); no registry byte outside
row 2 / state 2 changes; a record is appended exactly when the run reaches
the commit, and the transfer is never called before it; a charged request
never appends without reaching the transfer; on a rejection before the
commit row 2 / state 2 are unchanged and nothing leaks; after the commit
every new allocation is owned by row 2 / state 2 and the name buffer is
freed.

## Evidence

46 handler runs (37 reach the charge check; 22 pass it):

| result | runs | cause |
| --- | --- | --- |
| `0x18f` before the stake gate | 15 | `hold + price > total`, `hold + price` wraps, no row for the payer, no entry for the token, `hold > total` |
| boundary `transfer` (registry row appended) | 17 | charge check passed; stake gate, owner check, asset step and commit ran |
| `0x1a2`, counter +1 | 2 | `ok` stand-in: `used` 0 -> 1, 6 -> 7 |
| `0x18f` after the commit | 1 | `fail` stand-in: the error is returned, the new record stays in row 2 |
| `0x11a`, `0xf4` | 2 | charge check passed, then stake short / other owner: no transfer, registry unchanged |
| `0x18c` | 3 | non-reserve request on a context whose first byte is 1 or 3 (with and without a price limit) |
| boundary `price` | 3 | context first byte 0 (tags 0 and 0x100), reserve or not |
| `0x1a2` without charge | 2 | 2 records (free) and zero caller: no charge, counter unchanged |
| `0xf0` | 1 | `used` 7 refused before the fee helper |

Findings:

- Fixed price: a reserve request (`R8` bit 0, `R9 == 0`) on a context whose
  first byte is nonzero takes price = context `+0x08` and token = context
  `+0x30` (`0x2c4e38b`, `0x2c4e38f`); tags 1, 3 and 0x301 behave alike, tag
  0x100 goes to the gas price. A non-reserve request always calls the gas
  price, which refuses a nonzero first byte with `0x18c` (`0x3be57a5`).
- Charge check `0x3bf4fa0(exchange + 0x80, &caller, token, price)`: the
  caller's spot row (`+0x3f0` map) and the token entry give
  `(total, hold)`; missing row or entry gives `(0, 0)`. It passes when
  `hold + price` does not wrap and is `<= total` (equality passes; `hold
  = 2^64-10, price 9, total 2^64-1` passes, price 10 fails). Price 0 passes
  even with no row. It writes nothing; the payer is the caller (`RDX`), not
  the owner.
- Order: the charge check runs inside the fee helper, before the stake gate;
  an unaffordable request never reaches the stake lookup. The transfer
  `0x2a80930` runs only after the commit (`0x2c47148`), with price, token
  and reserve byte from the fee helper and the context pointer in `r9`.
- With the `fail` stand-in the handler returns the transfer's status and the
  committed record stays in row 2 (no undo in `0x2c46270`). Whether an
  outer caller rolls state back is not established here.
- Counter: after a successful transfer of a reserve request the tail looks
  the row up through `0x446b3f0` and adds 1 to row `+0x448` with saturation
  (`inc`, `cmovne`, `-1`), skipping a Main row (`+0x378` niche). Zero-caller
  and fewer-than-3-record reserve requests are exempt from the charge and do
  not count. The plain-charge branch (`bpl == 0` at `0x2c47156`) and the
  Main skip are not reached by any run here (a plain charge needs the gas
  price; a Main reserve request is refused or exempt earlier); they rest on
  the instruction bytes only.

## Implementation and comparison

`tests/register_asset_charge_emulated.rs` rebuilds each scenario as round 8
did, then runs `check_helper_prefix`, `existing_registration_fee`,
`RegistrationFee::fixed_charge`, `registration_charge_affordable` (on the
fixture entry for the caller), `check_registration_stake`,
`register_after_stake` and, per `mode`, the transfer outcome and
`note_reserve_deployment`. It checks status, boundary label (price, token,
reserve byte, payer), that the charge check ran with the same token and
price exactly when #115 ran it, that only slot 2 changes and only when a
record was appended, the record, and `n_reserve_deployments_used`. 46/46
runs agree; `charge_check_boundaries` adds the saturation of the counter.

Target corruption controls (`--self-test`), each changes its scenario:
`setbe -> setb` (`0x3bf50bc`), wrap test `jb -> jae` (`0x3bf50c2`), value word
`+0x08 -> +0x10` (`0x3bf50ac`), BTreeMap value base `+0x48 -> +0x50`
(`0x3bf50a5`), token `+0x30 -> +0x38` (`0x2c4e38f`), price first-byte test
forced (`0x3be57a8`), counter byte `1 -> 2` (`0x2c47156`), counter field
`+0x448 -> +0x440` (`0x2c47183`). A changed oracle row is detected.

Rust mutation controls (`mutants.sh`, temporary copies, oracle test only),
each fails the replay: `<=` -> `<`; wrapping add; missing entry as
`(u64::MAX, 0)`; token dropped; `tag == 1` instead of the first byte; `0x18c`
never; counter `+2`.

## Results and limitations

- Behavior: the fixed-price charge check of RegisterAsset and the reserve
  counter are reproduced; the Rust model gains them.
- Not established: the transfer `0x2a80930` (debit, fee destination,
  failure modes); the gas price on a zero first byte (time/price helpers);
  spot maps with two or more rows; whether an outer caller undoes the commit
  when the transfer fails; the meaning of the context fields beyond price
  and token; the action field names behind `R8`/`R9`.
- No byte window, no identity credit, no gate change.
- Next question: run `0x2a80930` (645-byte FDE) on the same fixture and
  check which spot entries it debits and credits, and whether it can fail
  after a passing charge check.
