# RE-008 #3928: does the signer weight builder 0x4224b30 match `select_epoch_owners` + `signer_weights`?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`snapshot.rs`
  `select_epoch_owners`, `select_ranked_owners`, `SelectedOwners::voting_weights`;
  `snapshot/rank.rs` `rank_owners`; `validator_lifecycle.rs` `signer_weights`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `f8b6b5cea9`. No reference source was used.
- Claim status: the FDE extent, the call targets, the input layouts and every output in
  `vectors.tsv` are **observations** from interpreting target bytes with `tools/x86_115.py`.
  Field names (row cap, epoch minimum, self-delegation minimum, protected keys) are
  **inferences** taken from `RE-008-node115-staking-crate-map/active-owner-ranking`,
  `.../selected-owner-weights`, `RE-008-staking-owner-minima-3d70a50` and
  `RE-008-i3928-current-stakes-115`. Those packets checked parts of this function statically.
  This packet runs the whole builder.
- Scope included: the builder `0x4224b30..0x42258c8` (3,480 B, exact FDE). It is called through
  slot `0x64e8d08` by the jailing body at `0x3c3c585` and by the projections at `0x4224150` and
  `0x422c3c0`. All 33 functions it reaches in these cases run on target bytes:
  - collection `0x3d70a50`
  - ranking: insertion sort `0x4362d10` for 2..=20 rows, and driftsort `0x36ea3e0`/`0x3e1cc70`/`0x42fedf0` for 21+ rows
  - eligibility and row cap `0x3bcc5b0`/`0x3d5d540`, with record and delegation searches
  - dedup `0x3d99000`
  - scaling to 1000 and the protected top-up, with entry/or_insert `0x3ccd670`/`0x3f18ba0`
  - signer projection `0x3bcb9a0`/`0x3dbfff0`
- Scope excluded:
  - chain 3, which takes its protected set from the OnceLock at `0x64fdb90`
  - B-tree forms of the state maps and of the output (more than 64 rows)
  - unwind paths
  - byte identity

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-signer-weights-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 6 byte-patch controls (~2 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test signer_weights_115
sh $p/mutants.sh                    # 5 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` reuses the machine harness of `../RE-008-i3928-vote-tracker-emulation/emulate.py`.
That packet's MANIFEST pins the harness. `offline.log` holds the output of these commands.

## Evidence

Entry ABI as executed:

- `rdi`: output `L1Map<Address, u64>` (32-B ring rows, weight at +0x18)
- `rsi`: resolved stake-history value
  - +0: row cap `Option<usize>`, tag byte at +0 and value at +8 (`0x4224d17`)
  - +0x10: owner -> stake map, 40-B ring rows with the epoch minimum at +24 and the current stake at +32 (`0x3d70a50`)
- `dl`: chain selector (4 here)
- `rcx`: staking state
  - +0xd0: validator records, 0x70-B rows with the owner at +0 and the signer at +0x54
  - +0xf0: delegations, 0x38-B rows of user -> (validator -> delegation); inner rows are 0x30 B with the amount at +0x18 (`0x3d5d8a3..0x3d5d8bb`)
  - +0x308: self-delegation minimum

The protected keys come from slot `0x64e5be8` (`0x46f3fc0`, the only stub). It returns a
`BTreeSet<Address>` (root, height, len) with leaf keys at +0x8 and len at +0xe6. The builder reads
it at `0x4362d4a`, `0x3d5d718`, `0x42252dd` and `0x4225408`.

There are 32 cases in `vectors.tsv`. In every case the target output equals the Python mirror of
the Rust model in `emulate.py` and `src/node115-staking/tests/signer_weights_115.rs`. The cases
cover:

- **Ranking:** protected owners first, then epoch minimum descending, ties by owner address. The row cap (None, 0, 1, above the length) is applied after the eligibility filter, so skipped owners do not use cap slots.
- **Eligibility:** a validator record is required. A protected owner, or a minimum of 0, bypasses the self-delegation check; otherwise the amount must be >= the minimum (an equal amount is accepted). Missing delegations are rejected, and u64::MAX minimum and amount are covered.
- **Zero stakes:** if every stake is zero, weights fall back to 1, for protected owners only when the protected set is non-empty.
- **Overflow:** an overflowing total leaves the weights unscaled. A product overflow leaves the rows scaled so far at their new values.
- **Scaling:** floor division to 1000.
- **Protected top-up:** with 4 or more protected keys the top-up is ceil((2*scaled + 3*largest - 3*protected_sum + 1) / (n - 3)) per protected key, including protected keys that have no record or stake row. With 3 protected keys there is no top-up, and a protected majority produces no gap.
- **Signer projection:** a missing profile keeps the owner address. When signers collide, the last row in owner order wins, both for a signer equal to an unregistered protected owner and for swapped signers.
- **Row counts:** 20 rows (insertion sort) and 21 and 40 rows (driftsort).

Byte-patch controls (each must make the emulation disagree with the model or halt, 6/6 detected):

- scale `0x3e8`->`0x3e7` at `0x422529c`
- protected threshold `cmp rbx,4`->`5` at `0x422540d`
- gap factor `3`->`2` at `0x42253c6`
- self-delegation `jb`->`jbe` at `0x3d5d8c2`
- owner tie-break `jns`->`js` at `0x4362f74`
- protected-first `xor dil,1`->`0` at `0x4362f41`

## Implementation and comparison

No model change was needed. `select_epoch_owners` followed by `signer_weights` agrees with all 32
cases. `mutants.sh` makes five model changes, and the replay test fails on each:

- scale 1000->999
- protected `>= 4`->`> 4`
- self-delegation `>=`->`>`
- reversed owner tie-break
- keep the first colliding signer instead of the last

## Results and limitations

- 32 emulated cases, 537 of the builder's 809 instructions executed, 33 functions entered on target bytes, 6/6 byte controls, 5/5 Rust mutants killed. No progress gate is requested and no byte window is added.
- Not executed:
  - the chain-3 OnceLock path (`0x4224b5c..0x4224ba7`, `0x42257dd`)
  - B-tree forms of the stake map, the records, the delegations and the output
  - unwind and panic paths
- With this packet, the weights that the jailing body hands to the vote tracker
  (`RE-008-i3928-vote-tracker-emulation`) are covered by target-byte execution. In that packet's
  `body` rows the builder is still a fixture stub.
- Next question: chain the builder into the body run, so that one vote sequence executes from the
  stake row and validator records through to `jail_validator`; or move on to the lifecycle body
  `0x3c3d480`.
