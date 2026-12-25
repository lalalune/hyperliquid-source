# RE-011 #3917: the global votes behind the Bridge2 members `dvpd` and `oaw`

Question: which governance votes set how long a finished deposit waits in `dvp`, and which ones stop and allow
withdrawals over the bridge?

- Component ID: `bridge` (#3917). The Rust change is in `src/exchange`, which holds the global votes.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: the commit that adds this packet. The handler rig comes from the merged
  RE-009-i3923-hard-policy-vote-115.
- Claim status: the table is observed by interpreting the target bytes. The binary is never run. The meanings of the two
  switches are inferences from their use in `withdraw3`.
- Scope included: words 118 and 95 (`L` and `o`) of a selected global vote, from the entry of each handler to its return.
- Scope excluded: how a vote is selected (RE-010-node115-exchange-global-vote), and the other four forms of word 95:
  `d`, `b`, `l`, `i`. No gate is requested.

## Reproduce

From the repository root, Python 3.12 and rustc 1.95.0, offline, no side effects:

```sh
python3 -B research/work-items/RE-011-i3917-bridge-switch-votes/verify.py      # seconds
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test bridge_switch_votes_emulated
python3 -B research/work-items/RE-011-i3917-bridge-switch-votes/mutants.py     # restores the source
(cd research/work-items/RE-011-i3917-bridge-switch-votes && sha256sum -c MANIFEST.sha256)
```

## Evidence

Addresses are virtual. Offsets are from the exchange state. Bridge2 starts at `+0xba0`, and at `+0x1710` in the state of
the third handler.

| Vote | Effect | `0x28cd7a0` | `0x538cd30` | `0x5397b50` |
| --- | --- | --- | --- | --- |
| word 118 (`ccc`), a text | `dvpd` (`+0xd60`) is the number of seconds | `0x28cf1d2` | `0x538e76a` | `0x539958a` |
| word 95 (`BB`), `L`, a bool | sets the switch at `+0x37da`; `false` also clears `oaw` | `0x28d466e` | in `0x538da8b` | in `0x53988ab` |
| word 95 (`BB`), `o`, a bool | sets `oaw` (`+0xd84`) | `0x28d469a` | in `0x538da8b` | in `0x53988ab` |

- `dvpd` and `oaw` are the names that the serializer `0x44d2370` writes for Bridge2 `+0x1c0` and `+0x1e4`.
- `withdraw3` refuses with `0x28` while the switch is set and `oaw` is not (RE-011-node115-withdraw3). So `L` stops
  withdrawals, `o` lets them through all the same, and lifting the stop takes that exception back. The end of a block
  sets the same switch after a failed settlement (RE-010-node115-end-block-caller), and the USDC path to the EVM is closed
  while it is set (RE-004-i3908-spot-send-body-checks).
- `L` with `true` also calls the reporter `0x4524e40` with level 3. Nothing else does.
- The number of word 118 goes through `0x25d5950` (`0x50bb630` in the other two handlers) and `0x421e630`. A text above
  100 bytes gives `0x158`, one that is no decimal `0xb0`, a negative number `0x154`. `-0` is accepted as 0.

[oracle.tsv](oracle.tsv) has 73 votes: 57 texts, and both bools for each of the four states of the switch and `oaw`. The
three handlers give the same rows, with all offsets of the third moved by `0xb70`. The rest of the `0x6000` bytes of
state stays as it was, and every string is freed; otherwise the run stops.

Control: each of the 13 conditional jumps in the two arms of `0x28cd7a0` and in the number functions was turned around.
10 change a row. The other three (`0x25d59e4`, `0x25d5b4c`, `0x25d5b6b`) only decide whether `0x25d5950` looks at the
sign, and `0x421e630` refuses a negative number anyway.

## Implementation and comparison

`Exchange::apply_global` in `src/exchange/src/global_actions.rs` now applies `ccc`, `BB(L)` and `BB(o)`, which it refused
as unsupported. `src/exchange/tests/bridge_switch_votes_emulated.rs` replays all 73 rows with equal status, `dvpd` bits
and switches. 8 of 8 faults in the Rust code fail it.

## Results and limitations

- `GlobalSettings` holds `dvpd` and `oaw`. The bridge crate has its own members of these names in `Bridge2State`. `hl-node`
  applies the votes to those, and its `withdraw3` looks at the switch, since RE-011-i3917-bridge-reserve-vote.
- #115 gives a state without `dvpd` 10 seconds ([packet](../RE-011-i3917-bridge-absent-members/README.md)).
- No progress gate changes.

Next question: what do the forms `d`, `b`, `l` and `i` of word 95 do (`0x28ce538`, `0x28d4578`, `0x28d45f3`,
`0x28d455b`)?
