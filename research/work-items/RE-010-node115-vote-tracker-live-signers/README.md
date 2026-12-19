# RE-010 #3924 · the l1 vote tracker chain on live staking states, active-signer builder 0x4224b30 interpreted

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). The tracker 0x3691520 builds the
  active-signer map through slot 0x64e8d08 (0x4224b30) at 0x369196d and, for a new entry, again inside the weights
  builder 0x4224130 (0x4224150). [RE-010-node115-vote-tracker-weights](../RE-010-node115-vote-tracker-weights/README.md)
  stubbed that builder; here it runs on target bytes, so one vote executes from the live stake map, records and
  delegations through to the reply. `l1_vote::live_active_signers` and `l1_vote::tracker_vote_live` model it.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `c2b7f0dc97`. Only static ELF reads and the offline interpreter `tools/x86_115.py` were
  used; the node was not executed.
- Claim status:
  - **Observations** (interpreted or read from the bytes): the slot bindings, the FDE extent, the witness
    instructions, every row of [chain.tsv](chain.tsv) and the controls.
  - **Inferences**: the field names (row cap, epoch minimum, current stake, self-delegation minimum, protected keys),
    taken from [RE-008-i3928-signer-weights-emulation](../RE-008-i3928-signer-weights-emulation/README.md) and the
    packets it cites; that "live" means the tracker passes the staking state itself as the stake-history row.
  - **Not derived**: what the chain-3 OnceLock at 0x64fdb90 holds on a real node (the fixture writes a set there).
- Scope included: 0x4224b30 (3,480 B, exact FDE 0x4224b30..0x42258c8) and its callees as listed by the RE-008 packet,
  run inside the tracker chain of the weights packet (0x3691520, 0x4224130, 0x3f0e460 and everything below them);
  95 functions entered (sizes in [offline.log](offline.log)), including the B-tree iterator 0x37c2ef0 for the stake map
  in B-tree form, which the RE-008 packet did not run. Stand-ins: the protected-key lookup 0x46f3fc0 (slot 0x64e5be8,
  argument = chain byte, checked), the prefix query 0x3f0ed80 (false), the vote drop 0x36dfda0, memcmp/memcpy, a bump
  allocator and the panic entries (halt). For chain 3 the OnceLock words are written to the interpreter's static map
  (0x64fdba8 = 0, set at 0x64fdb90).
- Scope excluded: byte identity (no window is claimed), the output map of 0x4224b30 in B-tree form (more than 64
  signers), admission (passed with the bypass byte as in the admission packet), non-text vote keys, the arm-21
  selection wiring (see open items).
- Prior work: the weights packet above (pinned harness, loaded from its `verify.py`) and the RE-008 packet (pinned
  callee list and the Python mirror `model` of node115-staking's `select_epoch_owners` + `signer_weights`).

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-tracker-live-signers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives chain.tsv, 5 byte-patch controls (~4 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_tracker_live_signers_115 -- --nocapture)
```

`verify.py --discover` re-finds missing callees (none). Python 3.12.3 (standard library), rustc/cargo 1.95.0.
[offline.log](offline.log) has the output.

## Evidence

**The live call.** The tracker (0x369196d) and 0x4224130 (0x4224150) both call 0x4224b30 as (out, staking, chain,
staking): the staking state is its own stake-history row. So the row cap is the `Option<usize>` at staking +0x00
(`cmpb $0x0,(%r13)` at 0x4224d17, `je` 0x4224d23: tag 0 = no cap; value at +0x08), the ranked map is the live stake
map at +0x10, and eligibility reads the records at +0xd0, the delegations at +0xf0 and the minimum at +0x308. The chain
byte selects the protected keys: `cmp $0x3,%bpl` at 0x4224b4e / 0x4224ca0 reads the OnceLock set at 0x64fdb90 for chain
3, other chains call slot 0x64e5be8 (0x4224bad, 0x4224cc9), twice per build.

**Setup and edit rows** (24): 0x4224b30 called directly on the live state; every output equals the RE-008 Python
mirror of `select_epoch_owners` + `signer_weights` (checked in `verify.py`, else halt) and the Rust functions.

**Chain** ([chain.tsv](chain.tsv)): 20 scenarios, 97 rows (20 setup rows, 4 edits, 73 votes: 17 `ok:1`, 29 `ok:0`, 26
`err:0x98`, 1 `err:0x95`). Findings:

- A new key is admitted only if the voter's profile signer is a key of the live active map, and the entry's weights
  are every staked owner whose profile signer is such a key, with its **current** stake. Selection is by the
  **epoch minimum**: with cap 1, o10 (minimum 50, stake 1) is selected over o40 (minimum 10, stake 1000); o40 is
  refused (0x98) and o10 alone fires (`cap_ranks_minimum_not_current`). Ties go to the lower owner
  (`cap_tie_lower_owner_first`).
- The row cap and the self-delegation minimum restrict who may open a key: cap 2 admits only s40/s30 (`cap_two`),
  cap 0 refuses everyone (`cap_zero`), an amount equal to the minimum is accepted and one below refused
  (`self_delegation_minimum`), a protected owner bypasses the minimum (`protected_bypass_minimum`).
- An owner that was **not** selected still gets a weight and may open a key when its profile signer is the signer of
  a selected owner (`signer_shared_by_unselected_owner`: o10 is beyond the cap but shares s40) or a protected key
  without a record, which the top-up puts in the map under its own address
  (`protected_unregistered_key_admits_owner`: o50 with signer o66 votes with weight 600).
- A key counts whatever its scaled weight: an owner scaled to 0 of 1000 still opens the key and fires alone on its
  current stake (`zero_scaled_weight_counts`). All-zero minima fall back to weight 1 (`all_zero_minimums`).
- A staked owner without a record is not selected and gets 0x95 on a new key, 0x98 on an existing one
  (`staked_without_record`).
- The map is rebuilt for every new key and only then: after a stake, self-delegation or cap edit, a new key sees the
  new selection while an existing entry keeps its snapshot (`stake_edit_reranks_new_keys`, `self_edit_admits`,
  `cap_edit_admits`; o10 refused on k1 after the cap is removed because k1's weights were taken under cap 3).
- 40 owners with cap 25, minimum 3 and two protected keys (driftsort path), stake maps in B-tree form (11-key and
  2-key leaves), and chain 3 with and without OnceLock keys agree too. `active_calls` (protected-key lookups / 2) is 2
  for a vote that creates an entry, 1 when the new key is refused, 0 for a tracked key; it is not counted for chain 3.

Byte-patch controls (each must change chain.tsv):

| Control | rows changed |
| --- | --- |
| row cap always None (`je` → `jmp` at 0x4224d23) | 92 |
| self-delegation `jb` → `jbe` (0x3d5d8c3) | 76 |
| protected top-up threshold 4 → 6 (0x4225410) | 59 |
| chain test 3 → 4 (0x4224b51, 0x4224ca3) | 97 |
| owner tie-break `jns` → `js` (0x4362f75) | 83 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT), on node115-staking's types and functions (reused, not redefined):

- `live_active_signers(state, delegations, live_limit)`: the keys of `signer_weights(select_epoch_owners(
  delegations.active_stakes, live_limit, delegations))`;
- `tracker_vote_live(...)`: `tracker_vote` with the stakes at `delegations.active_stakes`, profile signers from
  `state.validators` and `live_active_signers` for the active map.

`src/action-dispatch/tests/vote_tracker_live_signers_115.rs` (MIT) replays chain.tsv: the 24 builder outputs (map
text and key set) and all 73 votes (reply, entry count, weights and their form, fraction, second fraction, finished
flag, round and the number of active-map builds) agree; `tracker_vote_live` and `tracker_vote` with a counting
closure give the same reply and tracker. Model controls, each detected: cap ignored (42 rows), self-delegation minimum
ignored (32), protected keys ignored (23), selected owners instead of signers (82), zero-weight signers dropped (11),
ranking by current stake (10). The whole action-dispatch test suite passes (344 tests).

## Results and limitations

97 rows; 24 builder outputs equal to the model; 5 binary controls and 6 model controls detected. No gate change and no
byte-window credit.

Open items:

- The arm-21 selection path still passes the tracker through `record`; it does not yet call `tracker_vote_live`
  because the selection state carries no staking view (live row cap, delegations, records).
- The chain-3 OnceLock contents and the output map in B-tree form (more than 64 signers) are not covered.
- Next question: give the arm-21 handler a staking view and call `tracker_vote_live` from it, replaying the handler
  rows of RE-010-node115-validator-l1-vote-behaviour through the full chain.
