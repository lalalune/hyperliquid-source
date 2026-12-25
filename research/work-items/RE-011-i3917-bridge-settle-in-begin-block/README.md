# RE-011 #3917: when a block settles the statistics of bridge deposits, and which user counter that lowers

Question: does every begin-block pass of #115 run the deposit statistics step, and what is the counter that it takes 2 off?

- Component ID: `bridge` (#3917). The Rust change is in `src/hl-node`, which runs `bridge::Bridge2State::settle_deposits`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: the commit that adds this packet. The vote handlers and the Bridge2 image come from the merged
  RE-011-i3917-bridge-state-bytes-sequence.
- Claim status: observed, by reading the control flow and interpreting the target bytes. The binary is never run.
- Scope included: `0x54c0390..0x54c03d8` of `0x54b66b0` and `0x54b3dc6..0x54b3e0e` of `0x54a9c70`, with the step they call.
- Scope excluded: the other work of both functions. No gate is requested.

## Reproduce

From the repository root, Python 3.12 with capstone and rustc 1.95.0, offline, no side effects:

```sh
python3 -B research/work-items/RE-011-i3917-bridge-settle-in-begin-block/verify.py      # about 5 min
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib settles_deposits_as_115
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --test deposit_votes
python3 -B research/work-items/RE-011-i3917-bridge-settle-in-begin-block/mutants.py     # restores the source
(cd research/work-items/RE-011-i3917-bridge-settle-in-begin-block && sha256sum -c MANIFEST.sha256)
```

## Evidence

Addresses are virtual. Offsets are from the exchange state, for the first and the second body.

1. `0x5483850` enters the begin-block function (`0x5483a78`, `0x5484194`) only when the block time starts a new period
   (`0x54839eb`). Each of the two functions has one return. With the call of the step taken out of the control flow
   (`0x54c03d3` -> `0x5aff7c0`, `0x54b3e09` -> `0x5afedf0`) that return cannot be reached, so every pass that returns
   runs the step. The two jump tables in each function (`0x926a0c`, `0x9269fc`) are followed.
2. The arguments: Bridge2 at `+0xba0` / `+0x1710`, the time given to the begin block, the member set at `+0xdb8` / `+0x1928`,
   and the exchange, whose user map at `+0x968` / `+0x14d8` holds the counters.
3. The step lowers the qword at `+0x10` of a 0x60-byte map entry (`0x5aff9dd..0x5aff9ef`: `sub 2`, 0 on a borrow).
   `0x2a8a600`, the lookup behind `userRateLimit`, returns entry `+0x08` for the same map, and its caller reads `+0x08`
   from there (`0x2b91aec`). So the counter is row `+0x08`: the request weight that every action of the user is charged
   (RE-012-i11361-action-usage-charge). **A member that reported a finished deposit gets 2 units of request weight back.**

[oracle.tsv](oracle.tsv) has 160 rows, equal for both bodies: a deposit that member 34 voted on, missed, voted on before
leaving the set, or that is still open; four pairs of delay and block time around the limit and one at once; and 8 values of
the counter, one of them no row. The vote handlers of #115 build the state, then the instructions above run up to the return
of the step. Any other changed word of the user row stops the run. `0x2a8a600` then finds the counter in all 160 images of
the second body.

Controls: 5 of 5 one-byte changes of the target code (the exchange, the amount, the counter's offset, the member set and
Bridge2) are detected.

## Implementation and comparison

- `src/hl-node/src/block_actions.rs`: `begin_block` calls `settle_deposits` once per period, with the members of
  `L1Validators` and the replay ledger, whose `usage` rows are that user map. Before, `dvp` and the votes on finished
  deposits only grew, and `dvs` stayed empty.
- Unit test `a_begin_block_settles_deposits_as_115_does`: 160 of 160 rows have equal `dvp`, votes, `dvs` and weight.
- `tests/deposit_votes.rs`: signed votes in blocks, a restart, and the settlement in a later block, with `nRequestsUsed` of
  `userRateLimit` before and after.
- [mutants.py](mutants.py): 5 of 5 faults in the Rust code fail the unit test.

## Results and limitations

- hl-node runs its begin-block work only when a period is configured. #115 always has one.
- In a state of #115 the map entry can exist with weight 0 for users that hl-node has no row for. The step leaves both at 0.
- hl-node starts with the `dvpd` that #115 gives a state without one, 10 seconds ([packet](../RE-011-i3917-bridge-absent-members/README.md)). A global
  vote can set another value (RE-011-i3917-bridge-switch-votes).
- No progress gate changes.

The question which function makes a Bridge2 state without a file is answered in the same packet: none that uses the
tracker names of the readers.
