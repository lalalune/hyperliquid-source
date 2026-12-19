# RE-011 #3917: the bridge signature round that a #115 begin block opens

- Component ID: `bridge` (issue #3917, "Behavior and integration": the epoch change
  step of the joint sequence; the caller side of `0x3688f90`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `9ec5f3d02e` (origin/main)
- Claim status: observation (caller bytes, slot binding, offsets); interpreted
  behavior (`0x36c8780` run by `tools/x86_115.py`); Rust behavior test
- Scope included: the head of `0x2bdf8f0` up to `0x2bdfa26` (publish, newest
  epoch, round opening, error drop) and the whole FDE `0x36c8780..0x36c8a05`.
- Scope excluded: the body of `0x3688f90` (byte-compared in
  `RE-011-i3917-bridge-tracker-start`, behavior in
  `RE-011-node115-bridge-validator-set-votes`), the publisher `0x36cab90`
  (`RE-017-node115-validator-snapshot-publication`), the B-tree iterator
  `0x37c6220` (stubbed), the rest of `0x2bdf8f0`, and the force-epoch arm 9
  path `0x2399040`, which makes the same two calls (`0x239912c`, `0x239914e`)
  but is not wired into `src/hl-node` here. No byte-window or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-begin-block-round/verify.py
cd src/hl-node && CARGO_TARGET_DIR=../../work/target-hl \
  cargo +1.95.0 test --offline --locked --lib -- begin_block_round a_published_snapshot
```

Python 3 with Capstone; Rust 1.95.0, offline, locked. Static only: the node is
never executed. `--write` regenerates `oracle.tsv`; without it the run fails on
drift. `offline.log` holds the outputs and the mutation runs.

## Evidence (observed in the pinned binary)

`0x2bdf8f0` (FDE `0x2bdf8f0..0x2beafa1`), the first begin-block step:

| VA | instruction | meaning |
| --- | --- | --- |
| `0x2bdf928` | `cmp qword [r14+0x28], 0` / `je 0x2bdfa26` | height 0: skip |
| `0x2bdf938` | `lea rbx, [r14+0x3f08]` | validator store |
| `0x2bdf950` | `mov rcx, [r14+0x3f68]` | store `+0x60`, next epoch |
| `0x2bdf967` | `call 0x36cab90` | publish |
| `0x2bdf96c` | `test al, al` / `je 0x2bdfa26` | nothing published: skip |
| `0x2bdf977` | `call [0x64e50f0]` | RELATIVE addend `0x36c8780`, on the store |
| `0x2bdf97d` | `cmp rax, 1` / `jne 0x2bdfa26` | `None`: skip |
| `0x2bdf987` | `lea rsi, [r14+0xc90]` | Bridge2 `+0xf0` |
| `0x2bdf996` | `call 0x3688f90` | `rdx` (the epoch) untouched since the slot returned |
| `0x2bdf99b` | `cmp word [rsp+0x130], 0x1a2` / `je 0x2bdfa21` | `Ok`: no drop |
| `0x2bdfa1c` | `call 0x2c94f00` | drop of the error; the block goes on at `0x2bdfa21` |

Exchange `+0xc90` is the validator-set signature tracker: both callers of
`0x44d69f0` (slot `0x64e6d50`, call sites `0x296e21b` and `0x2c1f2ab`) pass
Bridge2 as `rsi = Exchange+0xba0` (`0x296e1b9`, `0x2c1f231`), `0x44d69f0` takes
its tracker at `+0xf0` (`0x44d6f25`, `add r15, 0xf0`), and `0x3688f90` adds
`0x18` to reach the map (`0x3688f9f`), as it does in the tracker-start packet.
`0xf0` is `validator_set_signatures` in `BRIDGE2_FIELD_OFFSETS`.

`0x36c8780` reads the history `L1Map` at store `+0` in two arms. A ring
(word 0 is the capacity, then pointer, head, length; rows of `0x38` bytes, the
u64 key first) is walked as its two slices; a word 0 of `1 << 63` selects the
tree arm, which calls the B-tree iterator `0x37c6220`. Each step keeps the
current best unless `best.key > row.key` fails (`ja` at `0x36c8910`,
`0x36c8955`, `0x36c89d3`), so the result is the largest key by an unsigned
compare; `0x36c89e1..0x36c89e9` return `(rax, rdx) = (1, key)`, `0x36c89f6`
returns `rax = 0` for an empty map.

Interpreted: 16 histories (9 ring incl. wrapped and full rings, an empty ring
with a nonzero head, keys 0 and `u64::MAX`; 3 tree; 4 unsorted controls that
an `L1Map` cannot hold, which separate "largest" from "last" and signed from
unsigned). All 16 equal the largest key or `None` (`oracle.tsv`).
Mutation controls: inverting each of the three `ja` (to `jb`) and zeroing the
`Some` tag at `0x36c89e5` each change the table (4/4 killed).

## Implementation and comparison

- `src/hl-node/src/l1_validators.rs`: `L1Validators::begin_block` now returns
  `newest_epoch(store)` (`0x36c8780`, the last key of the ordered history) when
  `periodic_publish` (`0x36cab90`) published, else `None`.
- `src/hl-node/src/block_actions.rs`: `begin_block` opens
  `Bridge2State::open_signature_round(epoch)` (`0x3688f90`) with it and ignores
  the error, as `0x2bdfa1c` drops it.
- Tests: `newest_epoch_replays_the_interpreted_0x36c8780` replays all 16
  `oracle.tsv` rows; `begin_block_returns_the_newest_epoch_only_when_it_publishes`
  covers height 0, the same 190-second bucket, the next bucket and no store;
  `a_published_snapshot_opens_the_bridge_round_of_its_epoch` runs three empty
  blocks through `Plan::run` and checks that epoch 191 gets an empty open round,
  that a block in the same bucket opens nothing, and that publishing epoch 192
  over an already signed round (`0x9e`) keeps that round unchanged.
- `src/hl-node/tests/deposit_votes.rs`
  (`contract_signatures_are_checked_in_blocks`): its block publishes epoch 1 of
  the store, so the bridge now also holds the empty round of epoch 1; the test
  removes that round and still requires everything else to be unchanged.
- Rust mutation control: `newest_epoch` returning the first key fails the
  oracle replay and both behavior tests (see `offline.log`).

## Results and limitations

- Established: what `0x2bdf8f0` does with a successful publication (open the
  round of the newest history epoch on Bridge2 `+0xf0`, drop any error), and
  the full behavior of `0x36c8780` on both `L1Map` arms with the iterator stubbed.
- Not established: the iterator `0x37c6220` itself; the remainder of
  `0x2bdf8f0`; whether the hl-node `begin_block` guard placement equals the
  #115 caller of `0x2bdf8f0` (taken from the existing code, not re-derived);
  the force-epoch arm 9 caller `0x2399040`.
- No progress gate requested. Next question: run the joint sequence (deposit
  votes, credit, withdrawal request, signatures, finalization, pruning) across
  this begin-block epoch change on one `Ledgers`, against the interpreted
  oracles of the vote packets.
