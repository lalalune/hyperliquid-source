# RE-010 #11358: what writes the Locus `ust` rows that a multiSig needs

- Component ID: action admission and multiSig (`src/hl-node/src/block_actions.rs`),
  issue #11358, follow-up of [RE-010-i11358-multi-sig-users](../RE-010-i11358-multi-sig-users/README.md).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the anchors and the census in
  [`writers.tsv`](writers.tsv); inference where marked.
- Scope: which #115 code inserts rows into Locus `ust` (`+0x968`; `+0x14d8` in
  the code copies whose base is 0xb70 lower). Excluded: what each writer's
  callers are as actions, writers that receive the map pointer from a caller
  (wrappers such as `0x2a8cbc0`, `0x2b6e390`), and whether a row is ever
  removed.

Static only: the ELF is read and decoded by `tools/x86_115.py`; nothing was
executed.

## Question

The multiSig handler `0x4d90ee0` gives `0x12c` when the outer signer has no
row in Locus `ust` (`is_l1_user` in `action_wire::user::named::multi_sig`) (anchors `0x4d9112b`..`0x4d9125f` in the multi-sig-users
packet). hl-node does not keep `ust`. What writes its rows?

## Observed in the target

1. The map is an `IndexMap<User, row>`: entries `{cap, ptr, len}` at
   `+0x968/+0x970/+0x978`, the index table at `+0x980`, the hasher keys at
   `+0x9a0/+0x9a8`. Lookups hash with `0x4ef4560` and probe with `0x4eff000`;
   `0x582c250` finds or inserts the default row and returns its value
   (row `+0x8`). The spot transfer `0x54e6250` shows the whole sequence
   (`0x54e63ff`..`0x54e649d`) and then adds the valued amount / 10,000 to
   value `+0x10` of the recipient's row (`0x54e64b9`, `0x54e64c5`).
2. Replay admission `0x54848e0` (and its twin `0x54851a0`, `+0x14d8`):
   - An account without a row (`+0x978` count, `0x5484961`), not in the set at
     `+0x1078`, and not known to `0x3c3d240` (slot `0x64e4f18`) is refused with
     `0x36` (`0x5484b5c`).
   - After the nonce check returns `0x1a2` (`0x5484be6`), the account's row is
     found or inserted (`0x5484eca`; `0x5485068` for an expired action). Its
     value `+0x08` gains the action weight (`0x5484ecf`), five times over and
     with refusal `0xd0` when expired (`0x5484cf4`, `0x548506d`,
     `0x5485097`), and value `+0x30` gets the block time (Locus `+0x60`,
     `0x5484ee6`, `0x5484ef3`, `0x5485093`).
3. Census ([`check.py`](check.py) -> [`writers.tsv`](writers.tsv)): 90 pairs
   `mov rdi, [R + 0x9a0]; mov rsi, [R + 0x9a8]` (or `+0x1510/+0x1518`) in 58
   functions (36 with the map at `+0x968`, 22 at `+0x14d8`). 55 of them also
   call an inserting helper: `0x582c250` (40 functions), `0x2b6e540` (15),
   `0x26f6bd0` (13; all 13 also call `0x2b6e540`). The other three are the
   multiSig readers `0x4d90ee0`, `0x4d915c0` and `0x2d3cc30` (lookup
   `0x3ed26e0`, no insert). The writers include the admission twins, the spot
   transfer and sent pairs of `RE-004-i3908-b6-user-totals` (`0x54e6250`,
   `0x54e5f90`, `0x54ef0b0`, `0x54eeea0`), its `debit` `0x2a83960`, the
   action status `0x22ec9b0` and the dispatch bodies `0x55f4d60`/`0x55f4760`.

## Inferred

- `ust` is the per-user rate-limit record that `userRateLimit` reads
  (`RE-012-i11361-user-rate-limit-fields`: requests used at value `+0x08`,
  reserve at `+0x28`; volume at `+0x10`). A user gets a row when an action of
  theirs passes the nonce check (also when it is then refused as expired), and
  when one of the volume writers credits them.
- That a function calls an inserting helper does not show that the insert
  targets `ust`; only the anchored sites (transfer, admission) are shown.
- hl-node's `ReplayLedger::usage` (`src/hl-node/src/block_actions.rs`,
  `RE-012-i11361-action-usage-charge`) holds exactly the rows of point 2, keyed
  by the account the action acts for. So for a signer whose actions hl-node
  replayed from genesis, "has a `ust` row" equals `usage` containing it, as
  long as no row is removed (not shown either way). Rows made only by the volume
  writers are not in `usage`; for a state file the Locus `ust` field would
  have to be read (no codec yet).

## Not recovered

The actions behind most writers, the `+0x1078` set and `0x3c3d240`, the
wrappers that take the map from their caller, and any removal of rows.

## Evidence

- Change types: non-ui
- Proof of change: `check.py` authenticates the target, checks 7 call sites and
  20 code anchors, flips each of their 27 meaningful bytes once (each flip must
  break exactly one anchor), and re-derives `writers.tsv` from the ELF. See
  [offline.log](offline.log).
- Test results: `tests/test_locus_ust_writers_115.py` runs `check.py`.
- Runtime logs: [offline.log](offline.log). Nothing was executed from the target.

```sh
p=research/work-items/RE-010-i11358-locus-ust-writers
python3 -B $p/check.py
python3 -m pytest -q tests/test_locus_ust_writers_115.py
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change.
