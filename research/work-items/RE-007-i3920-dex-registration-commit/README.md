# RE-007 #3920: the #115 new-DEX registration chain, creation through commit

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row and control (the three
  functions and every function they reach were run from the binary's
  bytes). Validation of existing Rust: `DexRegistry::register_after_stake`,
  `Clearinghouse::for_creation` and `AssetRequest::indexed_step` (packets
  `RE-010-node115-dex-disable-precedence/pair-commit` and its siblings,
  which were static only) now replay all 65 rows.
- Scope included: the three calls `0x2c46270` makes on the `PrepareNew`
  route, in its order and with its argument layout:
  - creation `0x4469de0` (GOT `0x64e7c28`, round 5 harness);
  - asset step `0x38b3f90` (GOT `0x64e7c38`, FDE to `0x38b4546`) with
    admission `0x447d760` (FDE to `0x447db37`), apply `0x446bf60` (FDE to
    `0x446c1fa`), metadata `0x3c42130` (FDE to `0x3c4265d`), entry push
    `0x3f10940` (FDE to `0x3f109b2`) and entry constructor `0x38cca40` (FDE
    to `0x38ccc1d`) and their callees (decimal parser, scaling, ss lookup
    `0x421a8b0`, map insert `0x3cdfaa0`, B-tree insert, drops);
  - commit `0x38b4550` (GOT `0x64e7c48`, FDE to `0x38b46fd`).
- Excluded: the rest of `0x2c46270` (the name and length checks before the
  creation call, `0x2c4e2c0`, `0x2a8a770`, `0x446b170` and `0x2c59480`, and
  the tail after the commit, `0x421dc00`/`0x2a80930`/`0x446b3f0`); the
  `Existing` route through the asset step (only the commit's selector-1
  branch is run); `R8D != 0` (`0x2c46270` passes 0); asset counts at the
  per-DEX limit (a new row has none); `exchange +0xb9a` values above 3.

## Question

Round 5 left the commit open: after a successful creation, does `0x2c46270`
change only one appended row and one appended clearinghouse state, and does
the existing Rust model of the asset step and commit agree with #115?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-dex-registration-commit/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test dex_registration_commit_emulated)
sh research/work-items/RE-007-i3920-dex-registration-commit/mutants.sh
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`), seven
FDE extents, the three GOT slots and the four `%fs` sites, then runs 65
chains and compares them with [oracle.tsv](oracle.tsv) (`--write`
regenerates it). The binary is never executed. Only the jemalloc entry
points and libc memcpy/memmove/memset/bcmp are Python stubs; the allocator
stub checks every free against its allocation size. Output:
[offline.log](offline.log).

Harness (packet-local, no edit of `tools/x86_115.py`): the round-5 run
(`RE-007-i3920-dex-creation-success/verify.py`) with

- the four `%fs` instructions of `0x38cca40` (`0x38ccabe`, `0x38ccb63`,
  `0x38ccb69`, `0x38ccbe2`, the `RandomState` read) added to its prefix swap;
- both registry vectors made real allocations with capacity = length +
  spare, so the commit's growth path runs (`spare` 0) or not (`spare` > 0);
  clearinghouse states are patterned 0x200-byte blocks;
- the Main row's `+0x00` record vector holding `main_assets` names, for the
  `ss` lookup;
- `exchange +0xb9a` used for both the creation byte `+0x80` and the asset
  step's kind byte, as `0x2c46bdd` reads it once for both;
- the asset argument (0x38 bytes): coin `String` `+0x00`, oracle price
  `String` `+0x18`, `u32` margin table `+0x30`, `u8` `+0x34`, `u8`
  szDecimals `+0x35`; `R9` -> {`exchange +0x42ae`, `exchange +0xb9a`};
  `RDX` -> 12 bytes standing for `exchange +0x60`.

## Evidence

Registry effect (all 65 chains):

- 35 chains commit: status `0x1a2`, index = the new PDI. The row vector
  gains exactly the box's row (0x510 bytes as the asset step left them) and
  the state vector exactly the box's state (0x200 bytes). No other byte of
  the registry changes: every existing row and state, the Main asset
  records, schemas, exchange block, name and collateral stores. The commit
  frees only the 0x710 box. With `spare` 0 both buffers are reallocated
  (rows 1->2, 2->4, 3->6, 40->80; states 1->4, 2->4, 3->6, 40->80).
- 30 chains are rejected by the asset step: commit not reached, registry
  unchanged. Every allocation the chain made is freed, except the margin
  `Once` table owned by `.data` and the error payload owned by the
  returned record (the `0xf0` message String, or the suffix copy of `0x68`).
  The argument strings (name, full name, coin, price) are freed too.
- The asset step changes no registry byte in any chain; it edits only the
  box.

Asset step outcomes (stage = whether `0x446bf60` ran):

| status | stage | rows | cause |
| --- | --- | --- | --- |
| `0x1a2` | apply | 35 | accepted |
| `0xf0` | check | 7 | suffix not 1..9 bytes; non `[A-Z0-9]` suffix; cross margin |
| `0x156` | check | 5 | coin does not start with `xyz:` (case-sensitive) |
| `0x158` | check | 1 | coin over 100 bytes |
| `0x68` | check | 2 | `ss` present and the suffix is not a Main record |
| `0x41` | apply | 2 | szDecimals 7 or 255 |
| `0x16a` | apply | 2 | margin table 51, `0xffffffff` (50 is the seeded table) |
| `0x158` | apply | 1 | oracle price over 100 bytes |
| `0xb0` | apply | 4 | price text not a number (`abc`, empty, ` 1`, 100 `x`) |
| `0x152` | apply | 6 | price scales to 0, negative, or above `0x7ffffffffffffffe` |

New row contents after an accepted step (all 35): one 0x20-byte record
(name, margin table, `+0x34` byte, szDecimals); three oracle lanes in row
`+0x148` (price, price, the 12 bytes at `exchange +0x60`, twice, then
price, price, `0xf6401a`); the asset id `10000 * PDI` in the `+0x4c8` set;
and a 0x120-byte state entry whose `+0x108`, `+0x110`, `+0x118` are price,
asset id, 0. The price is the decimal scaled to `6 - szDecimals` digits,
ties to even (`10.5` at szDecimals 6 -> 10, `1.00015` at 2 -> 10002,
`0.0000025` at 0 -> 2). With `ss` present the `+0x428` map gains
`id -> Main index` (`xyz:ETH` -> `4e20:1`, `xyz:BTC` -> `4e20:0`).

Commit input controls (`verify.py`, not reachable through the creation path,
which rejects unequal vector lengths with `0xf0` "unexpected", round 4):

- row-vector length changed by +1 or -1 between the asset step and the
  commit: `0x194`, registry unchanged, the box and everything it owns freed
  (12 frees ending with the box), no allocation left;
- selector 1 (existing pair) with index 0, 1, 7: `0x1a2` and the same
  index, registry unchanged, nothing freed.

## Implementation and comparison

No source change. `tests/dex_registration_commit_emulated.rs` rebuilds each
registry (`register_main`/`register_hip3`, Main records from
`main_assets`), routes `xyz` as `PrepareNew`, and runs
`register_after_stake` with `Clearinghouse::for_creation` and
`AssetRequest::indexed_step`. All 65 rows agree: status, stage
(admission vs metadata), the `0xf0` messages, PDI, one appended slot or
none, the state entry words, the asset record, the three oracle lanes, the
tracked set and the `ss` map.

The exact decimal parser `0x43099f0` is outside the model (`parse_value`
takes it as a closure). The test supplies a stand-in for plain decimals
(optional `-`, digits, optional fraction) returning the documented native
word order; all other texts fall to the model's `f64` path, which gives
`0xb0` here as #115 does. The stand-in is not a claim about `0x43099f0`.

Target corruption controls (`--self-test`): the commit's stale check
`jne -> je` at `0x38b45ba` (base -> `0x194`); suffix bound `0xa -> 0xb` at
`0x447d920` (10-byte suffix accepted); szDecimals bound `6 -> 7` at
`0x3c4224a`; margin-table bound `0x32 -> 0x31` at `0x3c4226b` (49 ->
`0x16a`); the initial-lane stamp source `0x7bd538 -> 0x7bd539` at
`0x446c15d`. A changed oracle row is detected.

Rust mutation controls (`mutants.sh`, temporary copies only). Each of nine
edits fails the replay: suffix limit 9 -> 10; decimals bound 6 -> 7; key
bound `>= 50` -> `>= 49`; ties to odd; value cap `..fffe` -> `..ffff`;
initial-lane stamp; `ss` value `checked[0]`; seeded table 50 -> 51;
`word_108` from `applied[0]`.

## Results and limitations

- Behavior: for a new DEX the only registry change is one appended row and
  one appended state, both byte-equal to the box; rejections leave the
  registry unchanged and leak nothing. The existing Rust model agrees on all
  65 chains.
- Not established: the parts of `0x2c46270` before the creation call and
  after the commit; the asset step on the `Existing` route (live row edited
  in place); the `0x447d760` per-DEX asset limit reached by a non-empty row;
  the payload words of non-`0xf0` rejections beyond what `oracle.tsv`
  records; the decimal parser itself.
- No byte window, no identity credit, no gate change.
- Next question: run the `Existing` route (selector 1) through `0x38b3f90`
  on a committed row and check that only that row and its state change.
