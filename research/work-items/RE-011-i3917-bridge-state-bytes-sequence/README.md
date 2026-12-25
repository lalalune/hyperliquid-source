# RE-011 #3917: serialized Bridge2 state after every step, #115 against the bridge crate

Question: after the same deposit, withdrawal and validator-set steps, does `bridge::state_rmp::encode_bridge2_msgpack`
write the bytes that #115's own serializer writes for the state its own handlers left?

- Component ID: `bridge` (#3917). The Rust changes are in `src/bridge` and in the local ledger of `src/hl-node`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: the commit that adds this packet. The steps and the native images come from the merged packets
  RE-011-i3917-bridge-joint-sequence and the ones it loads.
- Claim status: the tables are observed by interpreting the target bytes. The binary is never run.
- Scope included: one native Bridge2 image per scenario, the handlers under "Evidence" run on it one after the other, and
  the serializer `0x44d2370` after every step.
- Scope excluded: signature recovery (the signer is given), the block path around these handlers, the values #115
  starts with (`dvpd`, the tracker names and `hsc`), and the action that sets `dvpd`. No gate is requested.

## Reproduce

From the repository root, Python 3.12 and rustc 1.95.0, offline, no side effects:

```sh
python3 -B research/work-items/RE-011-i3917-bridge-state-bytes-sequence/verify.py      # about 7 min, 8 processes
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml --test state_bytes_sequence_emulated
python3 -B research/work-items/RE-011-i3917-bridge-state-bytes-sequence/mutants.py     # restores the sources
(cd research/work-items/RE-011-i3917-bridge-state-bytes-sequence && sha256sum -c MANIFEST.sha256)
```

`verify.py` compares its tables with the committed ones; `--write` replaces them. Output: [offline.log](offline.log).

## Evidence

Addresses are virtual. `verify.py` prints how many instructions of each function ran.

| Step | #115 code that runs |
| --- | --- |
| vote of a validator or member | `0x44d6400`, then `0x44d6680` if it decides the deposit |
| new member fraction | `0x36879a0`, `0x3d5e200`, `0x44d6680` for each deposit it decides |
| statistics of a block | `0x5afedf0` or `0x5aff7c0`, with `0x57f2610` and `0x53758a0` |
| withdrawal: request, signature, finalization | `0x44d83f0`, `0x44d7210`, `0x44d7b10` |
| validator set: round, signature, finalization | `0x3688f90`, `0x44d69f0`, `0x44d7f10` |
| prune | `0x44d7860` |

[oracle.tsv](oracle.tsv) has 30 scenarios with 2,724 rows: the step, its result, and the state bytes as a difference from
the row before. The largest state has 51,157 bytes. Every row uses named fields, and the last one of each scenario the
compact form. A refused step left the bytes as they were, or `verify.py` stops.

Four things that the crate did differently, found by the comparison or while preparing it:

1. A finished deposit goes to the end of `dvp` (`+0x60`) with the block time (`0x44d6680`). The crate never filled `dvp`.
   The statistics of a later block take it out, drop the votes on it and count them for each member. The crate had these
   statistics only with callbacks for both, so no state ever lost its votes.
2. `0x44d6680` credits nothing at or below the last pruned block (`0x44d691b`), and changes nothing for a deposit that is
   finished already (`0x44d670b`). The crate credited both. A new fraction can finish a deposit in a pruned block; a vote
   on one is refused.
3. A withdrawal request already writes its vote into `withdrawal_signatures`, with no signatures: `vts` is
   `[[{destination, usd}, {vks: [], hvs: []}]]`. The crate wrote `vts: []` until the first signature.
4. A round opened by `0x3688f90` has the unit vote in the same way. The crate wrote `vts: []`.

The rows also settle two points that RE-011-i3917-bridge-validator-set-vote-maps-rmp left open. `qst` of both validator
set maps is the `decided` of the crate, and the crate keeps exactly the rows that #115 keeps after these steps.

`0x57f2610` takes only the head of `dvp`, and only if its time plus the `dvpd` seconds is not after the block time.
[maturity.tsv](maturity.tsv) has 888 calls for it alone: 332 took the record, 556 did not.

- The delay is rounded to nanoseconds, half to even, and is at most `i64::MAX` nanoseconds.
- A negative delay and NaN count as 0. So do infinity and delays from about 1.8e302 seconds, whose microseconds are not
  finite.
- Inside a leap second, a delay that ends before the second does keeps the leap second. A sum after the year 262142
  becomes the last time chrono holds.

## Implementation and comparison

- `src/bridge/src/machine.rs`, `deposit_votes.rs`, `dvp.rs`, `stats.rs`: `finish_deposit`, `take_member_voters`,
  `matures_at` and `Bridge2State::settle_deposits`. `state_rmp.rs`: the `vts` rows of points 3 and 4.
- `src/bridge/tests/state_bytes_sequence_emulated.rs` takes all steps on the crate: 2,724 of 2,724 rows have equal
  results and equal bytes, and 888 of 888 maturity calls agree. 64 records leave `dvp`.
- `src/bridge/tests/state_rmp_emulated.rs` now builds crate states only from rows with a `vts` row: 46 instead of 54
  withdrawal states and 86 instead of 106 validator-set states. The rows without one are still encoded and compared.
- `src/hl-node/src/bridge_ledger.rs` keeps `dvp`, `dvpd`, `hsc.i`, `dvs` and `lfd` in a new last section of the local
  ledger. It is left out if none is set, so older files still load.
- Controls: 6 of 6 patches of the target code change the table, and 15 of 15 faults in the Rust code fail the test.

## Results and limitations

- That `0x53758a0` returns nothing for an undecided deposit comes from reading it. A deposit in `dvp` is always decided,
  so no row shows it.
- `hl-node` does not call `settle_deposits` yet. #115 does so between two stage marks of begin block (`0x54b3e09`) and
  lowers a counter of the user table at exchange `+0x14d8`, which `hl-node` does not hold. Until then `dvp` only grows.
- #115's start value of `dvpd` is not known. The crate starts with 0.
- The steps go through the crate, not through signed blocks of `hl-node`.
- No progress gate changes.

Next question: which vote sets `dvpd` (`0x28cf26b` stores it at exchange `+0xd60`), and which value does a new
Bridge2 have?
