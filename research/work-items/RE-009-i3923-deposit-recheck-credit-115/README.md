# RE-009 #3923: dispatcher case 0 rechecks the Bridge2 deposit votes and credits what it decides

Question: the vote-round scan `0x36879a0` (RE-009-i3923-vote-round-quorum-scan-115) is the selector-0
arm of the threshold dispatchers, but what its rounds are, and what `0x3d5e200` / `0x54ee070` do with
its result, was open. Separately, the deposit-vote packet (RE-011-node115-bridge-deposit-votes) left
open where #115 sets the member fraction at `Bridge2 +0x50`.

- Component ID: `abci` (task RE-009, issue #3923): the threshold setters and dispatchers belong to
  the block-execution path that changes quorum fractions. The state they act on here is `bridge`
  (#3917); the Rust change is in `src/bridge`. No byte window is added.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `a9b5a57ccc`. The packet uses the merged shared interpreter
  `tools/x86_115.py` and imports the merged deposit-vote packet's `verify.py` (SHA-256
  `878b9abac43c88aafe2eeec5bac8d70470f3b149c9b012ef2ec456674fee9d18`, checked at import) for its vote
  harness, validator history, member set, allocator and memory stubs.
- Claim status: the call shapes under "Static" are read from the bytes; everything under "Executed"
  was observed by interpreting the instruction bytes offline. The binary is never run. Names
  ("deposit", "member fraction", "user table", "cents") are inferences.
- Scope included: the selector-0 path of three layouts, from the setter (or the dispatcher) through
  `0x36879a0`, `0x3d5e200` (494 B), the per-deposit credit (`0x54ee070` 1,557 B, `0x54ee690` 1,564 B,
  `0x2c00e90` 1,256 B) and the finish `0x44d6680`, with the shared stake check `0x36c7f70` run from
  target bytes. Votes that build the state run through `0x36ca5b0`, `0x44d6400` and `0x44d6680`.
- Scope excluded: what the credit's served callees do (user-table hash/find/entry, the activation
  `0x54ef2c0` / `0x54ef7b0` / `0x2c01570`, the balance credit `0x4472ea0`, the event writers, the
  user totals `0x2a8a8e0` of layout A); the second `f64` the setter stores at `Bridge2 +0x58`; who calls
  the layout-A dispatcher `0x2beecd0` (only `0x2bf2b2f`); unwind paths; byte identity.

## Reproduce

From the repository root, Python 3.12, standard library only (about 4 minutes, most of it mutation):

```sh
python3 -B research/work-items/RE-009-i3923-deposit-recheck-credit-115/verify.py
(cd research/work-items/RE-009-i3923-deposit-recheck-credit-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/bridge/Cargo.toml --test deposit_recheck_emulated --test deposit_votes_emulated
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-deposit-recheck-credit-115/model_mutants.py
```

`verify.py` regenerates `oracle.tsv`, `summary.json` and `mutants.tsv` and exits 0 only if they equal
the committed files, every set step of every layout matches the Python model with no bad free, the
three layouts give the same Bridge2 results, every negative control is caught and no reached mutant
survives (`--write` rewrites the files). `verify.log` is its raw output. `model-tests.log` is the raw
output of `model_mutants.py` (rustc 1.95.0; the script restores the source files).

## Static

Offsets are from the exchange state `S`.

| | layout B | layout C | layout A |
| --- | --- | --- | --- |
| vote handler passes Bridge2 / member set | `0x5869820`: `S+0xba0` / `S+0xdb8` (`0x58698d3`, `0x58698c4`) | `0x5869b50`: `S+0x1710` / `S+0x1928` (`0x5869c03`, `0x5869bf4`) | `0x283cc50` (RE-011) |
| setter, selector 0 store | `0x54cf1b0`: `S+0xbf0` (`0x54cf1f1`) | `0x54cf3c0`: `S+0x1760` (`0x54cf401`) | none known |
| dispatcher passes to `0x36879a0` | `0x54cae80`: `S+0xbb8` (`0x54caece`) | `0x54ca6b0`: `S+0x1728` (`0x54ca6fe`) | `0x2beecd0`: `S+0xbb8` (`0x2beed1e`) |
| credit per decided deposit | `0x54ee070` (`0x54cb00b`) | `0x54ee690` (`0x54ca83b`) | `0x2c00e90` (`0x2beee5b`) |
| credit finishes with `Bridge2 =` | `add rdi, 0xba0` (`0x54ee08d`) | `add rdi, 0x1710` (`0x54ee6ad`) | `add rdi, 0xba0` (RE-011 credit) |

So the object `O` of the scan packet is `Bridge2 +0x18`, the deposit-vote tracker: its round map
`O+0x18` is `Bridge2 +0x30` (0x88-byte rows: the 0x40-byte Ethereum event key, then the value whose
word `+0` marks an open deposit), and the count fraction `O+0x38` is `Bridge2 +0x50`, the member
fraction. The 32-byte "digest" of a candidate is the report `{usd: u64, user: [u8; 20], 4 B}`. The
dispatcher maps the scan's 0xa0-byte rows in place to 0x60-byte `(event, report)` rows (`0x3d5e200`,
shrinking the buffer with realloc when `cap*0xa0` is not a multiple of 0x60) and stops at an event
tag byte (`+0x38`) of 6 (`cmp al, 6` at `0x54caf86`), the `None` niche of the six event types. It
passes the block time `S+0x60` (u64) / `S+0x68` (u32) to each credit. `0x54ee070` and `0x54ee690` are
copies of `0x2c00e90` with its user-totals call `0x2a8a8e0` inlined; layout C keeps the DEX vector at
`S+0x1338`, the user table at `S+0x14d8`, and writes its event through slot `0x64ebc18`.

## Executed

Each scenario builds one exchange image with Bridge2 at its layout's offset, sends votes through the
target vote step, may change the validator powers, and runs set steps: layout B and C through the
setter (`S, 0, xmm0 = fraction, xmm1 = 1.0`), layout A by writing the pair and calling the dispatcher.
After every step the native maps are read back.

Results (`summary.json`): 78 scenarios, 1,114 steps per layout, **249 set steps per layout, 0
mismatches, 0 halts, 0 bad frees** in each of B, C and A. 59 deposits are decided by set steps, 55
of them credited. The three layouts give the same Bridge2 rows (`oracle.tsv` minus the credit log).
Every set step also passes these checks: the step writes nothing in `S` outside Bridge2's 0x1f0 bytes,
nothing in the DEX but its total at `+0x4a8`, and stores the pair exactly; every free matches a live
block and its size.

The rule (model in `verify.py`, all observed):

1. The setter stores the fraction; then every **open** deposit, in key order, is decided for its
   **first** report in storage order (user bytes, then amount) that passes now: stake by `0x36c7f70`
   (`2*total < 3*voted`, a total that overflows u64 fails) and members by the scan's count gate
   (fraction 0 or -0.0 passes, else voted members `>` fraction times the member count; NaN and +inf
   fail, -inf and -0.5 pass with no member vote, 1/3 of three members with one vote fails, 0.3
   passes). Decided deposits are never rescanned.
2. Unlike a vote (which decides only if this vote makes the report agree), the recheck decides reports
   that agreed already: after stake moves with the fraction unchanged (`stake_moved_same_fraction`),
   or after the member rule is relaxed.
3. Each decided deposit is finished by `0x44d6680` at the block time `S+0x60` (not the vote time):
   the finished row, the `+0x60` ring entry, and `bal` grows from 5 USDC (4,999,999 is finished, not
   credited; `bal` saturates after a report through slot `0x64e4ea8`).
4. A credited deposit then (layouts B/C, in this order): if the user has no row in DEX 0's table at
   `+0x68` and none in the spot table at `S+0x3f8`, takes the user-table entry (occupied or vacant), sets
   byte `+0x3e` and activates the user; credits DEX 0 (`0x4472ea0`); adds the amount to the DEX total
   `+0x4a8` (signed; overflow reported, then `i64::MAX`); writes the event; takes the user-table entry
   again and adds `usd / 10000` to the words `+0x10` and `+0x18` (each a signed add; an overflow is
   reported through the same slot and saturates, `stats_overflow`). Layout A does the same with
   `0x2a8a8e0(S, user, usd, 0)` in place of the last step.

Controls:

- Negative controls (wrong models rejected by the executed set steps, count of steps that catch
  each): `stale_fraction` 46, `rescan_decided` 29, `last_passing` 4, `zero_time` 48, `credit_all` 4,
  `dollars` 47.
- Mutation: every conditional jump of the case-0 continuation of `0x54cae80`, of `0x3d5e200` and of
  `0x54ee070` (layout B) and of `0x54ee690` (layout C) flipped and run on the 46 scenarios in which a
  set step decides something. A mutant is killed if a step halts, leaves the model, has a bad free,
  or changes the oracle rows or the blocks the step keeps. **42 of 49 killed; every reached site is
  killed.** The 7 unreached sites are the empty-buffer free and unwind paths of `0x3d5e200` and the
  hit exits of the multi-row DEX and spot searches (`0x54ee12c`, `0x54ee224`, `0x54ee755`, `0x54ee844`),
  which the one-row tables do not take.

## Implementation and comparison

`src/bridge`: `DepositTracker::decide_open` (`0x36879a0` over the tracker) and
`Bridge2State::set_deposit_member_fraction` (store the fraction, decide, finish each deposit); the
existing finish of `vote_eth_deposit` moved into a shared `finish_deposit` without change. The doc of
`member_fraction` now cites the setter. `tests/deposit_recheck_emulated.rs` replays all 1,114 steps
of `oracle.tsv` (votes, power changes and set steps, with the executed #115 state after each) and checks
the decided deposits and the Bridge2 state after every step. `model_mutants.py` builds five model
mutants (decided deposits rescanned, last agreeing report, deposit not marked, fraction not stored,
deposit not finished); each fails the replay, and the existing deposit-vote replay still passes.

## Results and limitations

- Established: what dispatcher case 0 does in all three layouts. The rounds of the scan packet are
  Bridge2 deposit votes; a threshold-setter change on selector 0 (or a call with the same fraction)
  decides the open deposits that now pass and credits them at the block time. This answers the open
  question of RE-011-node115-bridge-deposit-votes about `Bridge2 +0x50`.
- `hl-node` does not run the setter: wiring the action that reaches `0x538cd30` / `0x5397b50` (and the
  caller clamp of RE-009-i3923-hash-signature-threshold-dispatch-115) into blocks is not done.
- The user-table lookups and the credit's side effects outside Bridge2 are served by Python and only
  their order and arguments are checked. No progress gate changes (`identity` stays false).
- Next question: selector 1 (`0x5b94490` with the `S+0x4058` map), coordinated with the
  action-dispatch lane's interpretation of `0x3691520`.
