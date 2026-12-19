# RE-009 #3923: VoteGlobalAction::SetHardPolicy is the action that reaches the threshold setters

Question: the threshold setters `0x54cf1b0` / `0x54cf3c0` (RE-009-i3923-hash-signature-threshold-dispatch-115)
and the deposit recheck they start (RE-009-i3923-deposit-recheck-credit-115) were reached only from caller
snippets in two 44 KB functions. Which action is that, where do its selector byte, `xmm3` and the second value
come from, and does the third handler `0x28cd7a0` (layout A, whose setter was "none known") do the same?

- Component ID: `abci` (task RE-009, issue #3923): the setters change quorum fractions of the trackers
  the block-execution path rechecks. The action decoding is `action-wire` and the arm is in the
  vote_global.rs handlers that `exchange` models (`src/exchange/src/global_actions.rs`); the Rust change is
  `src/exchange/src/hard_policy.rs`. No byte window is added.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `324cbb2224`. Uses the merged shared interpreter `tools/x86_115.py` and imports
  the merged RE-010-node115-reserve-vote-text `verify.py` (SHA-256
  `7b054edf0da6a559cd9cb8c3f8a036839f0a66feeed086b4663513492f0e2f6c`, checked at import) for its handler rig
  (allocator with live-block check, memcpy, error drop hooks and the call closure of the text parsers).
- Claim status: the anchors under "Static" are read from the bytes; everything under "Executed" was observed
  by interpreting the instruction bytes offline. The binary is never run. The type and field names
  `VoteGlobalAction::SetHardPolicy`, `SignatureTrackerName` and `ValidatorHardPolicy {q, i}` are #115 strings
  (RE-001-node115-decoder-type-names: `0x1870f80`, `0x184f030`); "hard policy pair" for the tracker's
  `+0x38/+0x40` is an inference from them.
- Scope included: the word-113 arm of `0x538cd30`, `0x5397b50` and `0x28cd7a0` from handler entry to return
  (arm `[0x538d228, 0x538d3a2]` and its error blocks, and the two twins), with the text parser `0x421e4e0`,
  `0x43099f0` and `0x5c44b40` below it run from target bytes; the three `SignatureTrackerName` identifier
  visitors `0x2882620` (213 B), `0x4691b40` / `0x5359670` (227 B); the three setters with their dispatchers as
  hooks; the store anchors of the sequence decoder `0x1870f80`.
- Scope excluded: the vote selection that precedes the handler (RE-010-node115-exchange-global-vote); what
  each dispatcher does after the store (selectors 0, 2, 3 are executed in the earlier packets; selector 1,
  `0x5b94490` / `0x5b8b5a0` / layout A's, is not); the meaning of the second value `i`; executing the map /
  JSON decoders; `-0.0` (no text reaches it, see below); byte identity.

## Reproduce

From the repository root, Python 3.12, standard library only (about 10 s):

```sh
python3 -B research/work-items/RE-009-i3923-hard-policy-vote-115/verify.py
(cd research/work-items/RE-009-i3923-hard-policy-vote-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/exchange/Cargo.toml --test hard_policy_emulated
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hard-policy-vote-115/model_mutants.py
```

`verify.py` regenerates `oracle.tsv`, `summary.json` and `mutants.tsv` and exits 0 only if they equal the
committed files, every handler row equals the model, the three handlers give identical rows, every negative
control is caught and every mutant is killed (`--write` rewrites them). `verify.log` is its raw output;
`model-tests.log` is the raw output of `model_mutants.py` (rustc 1.95.0; it restores the source file).

## Static

Offsets are from the exchange state `S` (`rdx` of the handler, kept at `rsp+0x10`); the vote is `rsi`.

| | layout B | layout C | layout A |
| --- | --- | --- | --- |
| handler, jump table | `0x538cd30`, `0x92246c` | `0x5397b50`, `0x9226b4` | `0x28cd7a0`, `0x5fc024` |
| entry 93 (word 113 - 20) | `0x538d228` | `0x5398048` | `0x28cdc9c` |
| parse calls through `.got` `0x64e6af0` = `0x421e4e0` | `0x538d27d`, `0x538d2e4` | twins | `0x28cdcf1`, `0x28cdd58` |
| setter call | `0x538d39d` -> `0x54cf1b0` | `0x53981bd` -> `0x54cf3c0` | `0x28cde11` -> `0x2bf2a60` |
| setter's dispatcher | `0x54cae80` | `0x54ca6b0` | `0x2beecd0` (call at `0x2bf2b2f`) |

- The vote: the sequence decoder of `VoteGlobalAction::SetHardPolicy` `0x1870f80` writes word `0x71` at `+0`
  (`0x18710e8`), the name index at `+0x38` (`0x18710f3`), the first string `{cap, ptr, len}` at `+8..+0x20`
  and the second at `+0x20..+0x38`, in element order (name, then the two strings). action-wire has
  `113 => XX(UpperXx { n, q, i })` in the same order, so `q` is at `+8` and `i` at `+0x20`.
- The arm: `q` longer than 100 bytes (`cmp r14, 0x65; jae`) returns `0x158` with the length at `+0x18` after
  freeing both strings; otherwise `0x421e4e0(q)`, whose error status is returned as is; `q` is freed; then the
  same for `i`; then the caller clamp of the threshold packet and `setter(S, n, xmm0, xmm1)`; success `0x1a2`.
- `SignatureTrackerName` VARIANTS arrays `0x643faf8`, `0x6492818`, `0x64a78e8` list `d, v, l, a`.
- `0x2bf2a60` (525 B, 124 instructions) is `0x54cf1b0` with only rel32 targets and its table base
  (`0x60a720` for `0x926b0c`) changed; its selector-1 collector is `0x234d370` (`0x5b97860` in B and C).

## Executed

1. **Names.** Each visitor run on all 256 one-byte names and six others (262 inputs): `d` -> 0, `v` -> 1,
   `l` -> 2, `a` -> 3; the other 258 call the unknown-variant builder. All three visitors agree.
2. **Arm.** 101 votes (the 45 texts as `q` with `i = "1"`, the same 45 as `i` with `q = "0.5"`, the four names, and
   eight precedence pairs; one duplicate dropped) run through each of the three handlers from entry to return: **303 runs, 0
   mismatches, 0 halts, the three handlers give identical rows, every allocation is freed.** Each row equals
   "length check, `0x421e4e0` run alone on the same text, clamp" with `n` passed as the selector byte.
   65 accepted (12 stored at the 0.7 cap), 27 `0xb0`, 9 `0x158`.
   - Every decimal the parser accepts converts to a finite double, so the clamp's non-finite defaults (1.0)
     are not reached from this action: `nan`, `inf`, `-inf` and `1e400` are `0xb0`; `2^96` and `1_0` are
     accepted (and capped at 0.7).
   - `-0`, `-0.0` and `-1e-400` arrive as `+0.0`, so the `-0.0` case of the clamp is not reached either.
   - A bad `q` wins over a too-long `i`; a 100-byte text is accepted, 101 bytes is `0x158` with 101.
3. **Setters.** Each setter run for selectors 0..3 (and selector 1 over a two-row map) with `xmm0 = 0.25`,
   `xmm1 = -3.0`, the dispatcher a hook: B and A store at `S+0xbf0`, `S+0x4088` (and `+0xe8` of every
   0x130-byte row of the map at `S+0x4058`), `S+0x3dd0`, `S+0x3e88`; C at `S+0x1760`, `S+0x4bf8`, `S+0x4940`,
   `S+0x49f8`; each then calls its dispatcher with `(S, selector)`. So layout A has the same offsets as B.

Meaning of the names (inference from the stores and the earlier packets): `d` = the Bridge2 deposit-vote
tracker (`Bridge2+0x50/+0x58`, rechecked and credited by dispatcher case 0); `v` = the validator L1 vote
tracker at `S+0x4058` (`ValidatorL1VoteTracker.hc: ValidatorHardPolicy` and each action tracker);
`l` and `a` = the two hash-signature trackers at `S+0x3d98` / `S+0x3e50` (their `+0x38/+0x40`).

Controls:
- Negative models, rows that catch each: `no_clamp` 14, `cap_one` 10, `clamp_second` 43, `limit_101` 9,
  `i_first` 2, `name_order` 65.
- Mutation: every conditional jump of the arm, from the table entry to the setter call, flipped in each
  handler (8 per handler) and run on all 101 votes: **24 of 24 killed** (`mutants.tsv`, 35 to 101 rows each).

## Implementation and comparison

`exchange::hard_policy::hard_policy(&UpperXx) -> Result<HardPolicy, HardPolicyError>` reproduces the arm up to
the setter call: length bound, `action_dispatch::accounts::decimal_f64` (the existing model of `0x43099f0`
and `0x5c44b40`), `q` before `i`, and `clamp` (the caller clamp, bit for bit); `HardPolicy::selector` is the
name index. `tests/hard_policy_emulated.rs` replays all 101 rows of `oracle.tsv` (status, `0x158` length,
selector, both double bit patterns) and checks the bounds and precedence. This also validates
`decimal_f64` against the executed parser on these 45 texts. `model_mutants.py`: five model mutants (cap 1.0,
no floor at 0, second value clamped, limit 101, `i` parsed first) each fail the replay.

## Results and limitations

- Established: the threshold setters are reached by `VoteGlobalAction::SetHardPolicy` (word 113) in all three
  handlers; the selector is the tracker name (`d v l a` = 0..3), `xmm3` is `q` and the second value is `i`,
  both parsed by `0x421e4e0`; layout A's setter is `0x2bf2a60` (answers "none known" and "who calls
  `0x2beecd0`" in RE-009-i3923-deposit-recheck-credit-115).
- `apply_global` still returns `Unsupported` for `XX`: `Exchange` does not hold the trackers the setter
  writes, and `hl-node` does not apply VoteGlobal actions, so no block path runs this yet.
- No progress gate changes (`identity` stays false).
- Next question: execute dispatcher case 1 (`0x5b94490` over `S+0x4058`) after a `v` store, reusing the
  action-dispatch lane's validator L1 vote tracker model.
