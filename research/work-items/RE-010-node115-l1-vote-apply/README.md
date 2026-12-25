# RE-010 #3924 · l1 vote apply 0x2913750: what a decided validator_l1_vote changes (D, Q, C, P, G, E)

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). The handler 0x2bef7b0 calls 0x2913750 when
  the tracker 0x3691520 answers that the vote is decided. `exchange::l1_vote_apply` models it, and arm 21 of
  `Admission::handle` now hands it the decided vote.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `cec8f66b81`. Only static ELF reads and the offline interpreter `tools/x86_115.py`
  were used; the node was not executed.
- Claim status:
  - **Observations**, interpreted or read from the bytes: extents, replies, state writes, halts, the two tables, the
    mutant tables.
  - **Inference**: the field names `token_name_to_canonical_deployer` (+0x338) and `ta2` with `tes`/`trs`/`tea`/`erc`/`ie`
    (+0x398) come from the checkpoint field order, not from this code. The names of the staker roles come from
    `authorizeAqav2Role`.
- Scope included: 0x2913750 (2,585 B) and its copies 0x50d3f40 (timed) and 0x50d3530 (recording), 2,569 B each, on
  variants D, Q, C, P, G and E; for E also 0x2c51ab0 / 0x55c1110 / 0x55c1580 (1,132 B) and the staker check 0x2c57e90 /
  0x55cdd30 / 0x55cd8a0 (1,158 B).
- Scope excluded: variant O (0x2c59960, 8,544 B). The market halt 0x2bee760 is recorded, not interpreted
  (RE-010-node115-exchange-halt). For E, the total stake check 0x2c59480 and the EVM account read 0x434d930 are answered
  by the scenario. No byte-identity claim and no byte window.
- Prior work: [RE-010-node115-validator-l1-vote-handler](../RE-010-node115-validator-l1-vote-handler/README.md) stubbed
  this step. [RE-010-node115-vote-tracker-record](../RE-010-node115-vote-tracker-record/README.md) supplies the heap and
  map builders (verify.py pins its hash).

## Reproduce

```bash
p=research/work-items/RE-010-node115-l1-vote-apply
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"     # re-derives cases.tsv and mutants.tsv (~25 s)
python3 -B "$p/aqav2.py"      # re-derives aqav2.tsv and aqav2-mutants.tsv (~20 s)
(cd src/exchange && CARGO_TARGET_DIR=../../work/target-ex cargo test --offline --test l1_vote_apply_115)
```

Tools: Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

0x2913750(out, vote, exchange state). The reply word is 0x1a2 on success. The vote's strings are freed on every path,
except that C moves its name into the map.

| Vote | Effect | Refusals |
| --- | --- | --- |
| D(coin) | Halts one market. The coin is looked up as in perpDeploy (DEX prefix before the first `:`, then the whole name). Its asset goes through the wire id (+100,000 above 9,999, u32::MAX above 99,899,999) and the global vote `I`, which looks it up again (0x46aac00). | 0x158 over 100 bytes, 0x156 no such DEX, 0x68 no such coin, 0x64 (id at +8) asset not in the row of its id, 0x195 saturated id |
| Q(user, flag) | Adds or removes the user in the set at +0xb78 through the global vote `A`. | none |
| C(name, user) | Sets the canonical deployer of a token name at +0x338, replacing an old one. | 0xfb bad token name (0x4308890) |
| P(dex, flag) | Set: state byte +0x468 = 2 (whatever it was), then every market of the DEX is halted in order; the ids are `stored PDI * 10,000 + i`. Clear: the byte becomes 0 and nothing is resumed. | 0x158, 0x156 (also for the empty name) |
| G(coin, flag) | Fee setting of one HIP-3 coin (map at row +0x3c0). Set: mode 2 goes back to 1. Clear: any other mode goes to 2. A change clears the time and caps the value at 3.0. An entry equal to the default (1.0, mode 1, no time) is removed. | 0x158, 0x156 (also for the main DEX), 0x68, 0x1a1 for a DEX with the fixed schedule (+0x408), 0xf3 if the row of the asset id is the main DEX |
| E(token, 4 addresses) | Creates the `ta2` row of token 0, or replaces the two stakers of the existing row. | see below |

E, in the order of the checks: 0xfa (token at +8) for a token that does not exist; 0x101 for a token other than 0; 0x166
if both stakers are the same user. Then, first for the technical and then for the treasury staker: 0x166 unless the user
holds that role for token 0 at +0x3968, 0x166 if the user is a staker of a token other than 0, and the reply of the total
stake check (no additional requirement). Then 0x167 if token 0 has no EVM contract; 0x168 if the rebalance contract is that
contract; 0x169 if the treasury EVM address has code (a hash other than keccak of nothing; a zero hash counts as code) or
has a user row at +0x968. For an existing row, 0x168 if the rebalance contract differs, then 0x169 if the treasury EVM
address differs. A new row starts with empty daily records and `ie` = false; an existing row keeps both.

- [cases.tsv](cases.tsv): 207 scenarios for D, Q, C, P and G. [aqav2.tsv](aqav2.tsv): 60 for E, entered through
  0x2913750. The three copies give the same tables. The recording copy has its state fields from +0x7c0 on (not +0x338,
  +0x398 or the token rows) 0xb70 higher.
- Mutants: every conditional jump of the three apply bodies ([mutants.tsv](mutants.tsv), 93 jumps) and of the E handler
  and staker check ([aqav2-mutants.tsv](aqav2-mutants.tsv), 102 jumps) is inverted. All 153 reached jumps change a row. 42
  are not reached: in the apply body the O and E branches and the unwind code; in the staker check the B-tree
  forms of the role and token maps.

## Implementation and comparison

- `src/exchange/src/l1_vote_apply.rs` (MIT): `Exchange::apply_l1_vote`, `set_fee_mode`, `FeeScale`, `Aqav2Token`. It uses
  the existing coin lookup, `apply_validator_disabled` and the global vote `A`.
- `Exchange` gains `canonical_deployers` and `aqav2_tokens`. A DEX's `fee_scales` now keep the time of a setting.
- `Exchange::halt_market` is the halt 0x2bee760 split out of the perpDeploy arm, so both callers share it.
- Arm 21 of `Admission::handle` returns `HandlerArgs::ApplyL1Vote` for a decided vote instead of the raw action bytes.
- `src/exchange/tests/l1_vote_apply_115.rs`: both tables replay in full. A test with three equal validators runs D, P and
  G from the action bytes through the tracker to the state change: the first two votes reply 0, the third applies. When
  the apply step refuses (G on a main-DEX coin) only the third vote gets the error.

## Results and limitations

All 267 rows agree. There is no gate change.

- The fee settings are an IndexMap in node #115 (`swap_remove` on removal). The Rust map is ordered by key, so its
  iteration order can differ.
- The user map at +0x968 was run with zero or one row, the role and token maps in their compact form.
- **Open.** Variant O. The hl-node block executor still refuses `ValidatorL1VoteAction`: it has no tracker state.
  The recheck of open votes (`l1_vote_recheck`) also ends at this step and does not call it yet.
- **Next question.** Give hl-node's `plan` the tracker and the staking view, so that a committed block can carry the vote.
