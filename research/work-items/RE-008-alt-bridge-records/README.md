# RE-008 · Bridge state, block context, agents and multi-signature users (#3926, #3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Sixth set of MessagePack state decoders, checked with `census.py` of
RE-008-alt-state-decoders.

## Observations

`Bridge2` (reader 0x19c7de0, 15 fields; order from the dispatch table at +0x1af):

| Field | Type | When absent |
|---|---|---|
| `eth_id_to_deposit_votes` | `VoteTracker`, keyed by `EthEventId` (0x17dbc30) | error |
| `finished_deposits_data` | map `EthEventId` → `{u user, s usd: u64, t time}` | error |
| `dvp` | `VecDeque<(Time, EthEventId)>` (0x1b463b0) | empty |
| `dvpd` | `Duration` | 10 s (0x4593e8) |
| `dvs` | map `CValidator` → `{ms: Option<Time>, nv, ne: u64}`, each defaulted | empty |
| `lfd` | `Option<Time>` | `None` |
| `withdrawal_signatures`, `validator_set_signatures` | `SignatureTracker` (0x17f1820, 0x17d9650) | error |
| `withdrawal_finalized_votes`, `validator_set_finalized_votes` | `VoteTracker` (0x17d0dc0, 0x17e1440) | error |
| `finished_withdrawal_to_time` | map `(user, nonce)` → `Time` | error |
| `bal` | `UsdcNtl` | error |
| `last_pruned_deposit_block_number` | `u64` | 0 |
| `oaw` | `bool` | false |
| `r` | enum: `D {i, a: UsdcNtl}` stored as 1, `U` stored as 0 (0x17b60a0, 0x193fa10) | error |

* `EthEventId` (0x1b18ec0): `b`/`block_number`, `t`/`tx_index`,
  `e`/`event_type`, `i`/`event_index`, `h`/`tx_hash`.
* `Context` (0x1b3e730, 13 fields). Only `hardfork_height` (also
  `initial_height`), `height`, `time`, `prev_time`, `next_oid` and `next_lid`
  raise a missing-field error. `round` is also accepted as `consensus_round`.
  A missing `tx_index` becomes `Some(0)`, not `None` (+0x14e3 stores tag 1).
* `MainAgent` (0x1a43270): `v`/`validUntil: Option<Time>`, then `a`/`address`.
  `ExtraAgent` (0x18d8430): `n`/`name`, `v`/`validUntil`, `a`/`address`. Name
  and expiry default, the address does not.
* `MultiSigSigners` (0x195f500): `authorizedUsers`, also `au` and
  `authorized_users`, then `threshold`.

### Codegen units decide which old values are dropped

While reading a map, the generated code checks that a field is unset before it
stores the new value, so dropping the old value is dead code. In `Bridge2` the
node still contains that drop for `finished_deposits_data` (+0x8bf) and
`finished_withdrawal_to_time` (+0x168f), but not for `dvs`.

ThinLTO imports a callee of at most 100 IR instructions, and the drop only folds
when `BTreeMap::drop` was imported. At the default 16 units this crate leaves
helpers of `btree::navigate` in another unit, so the function stays small enough.
At 4 units they are inlined first, it is no longer imported, and `Bridge2` is
equal. `dvs` folds either way because its `dying_next` is shared and stays a call.
The harness therefore has four profiles that differ only in `codegen-units`;
each target copy is matched by whichever profile reproduces it. This says how the
node's helper modules were merged, not how many units its build asked for.

### Bridge2 sequence reader (added 2026-12-18)

`Bridge2`'s derived `visit_seq` over serde's byte `SeqDeserializer`
(`Copied<slice::Iter<u8>>`, rmp-serde `Error`) has 3,942 bytes in the node at
0x1800330 and 0x47d7580. The `units5` profile (`codegen-units = 5`) builds it
at 3,942 bytes and equal outside relocation fields at both addresses; the other
profiles build 3,886 (16 units) and 4,005 (8 units) bytes. The reader names its
record only through `invalid_length(i, &"struct Bridge2 with 15 elements")`,
a `&str` pair in `.data.rel.ro`. `census.py` does not read such pairs, so
`census_str.py` (this packet) runs `census.py` with one more attribution
source, the target string behind each `&str` operand, and `plan.json` lists
`Bridge2` among the record's names. Selection, operand checks and `--verify`
are those of `census.py`; the 13 earlier windows are unchanged.

Not equal, not registered: the third copy at 0x2f84690 (4,053 bytes; builds with
16, 8, 6, 5, 3, 2 and 1 units give 3,886 to 4,521 bytes, 4 units 225 bytes, never 4,053) and the
third `any_inner` copy at 0x30f5f90 (below). `offline.log` has the commands
and outputs.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| bridge | 4 | 47,338 | 44,546 |
| rust-core | 11 | 7,815 | 7,418 |
| Total | 15 | 55,153 | 51,964 |
<!-- /table -->

First-party credit needs one of the record's own names among the equal
constants. Everything else that matches is tagged as a dependency.

## Inference and limits

* Struct names come from the "struct X with N elements" strings of the target,
  paired by field count and meaning, not through a reference from each reader.
  `FinishedDeposit` and `EthEventId` are paired this way; the type names
  `DepositStats`, `BridgeReserve` and `BridgeEvent` are ours.
* The third copy of the `Bridge2` reader is different: its body has
  19,433 bytes (0x30f5f90), is not equal and is not registered.
* Built but not equal, so not registered: the outer reader of `CStaking`
  (0x182ac30), bridge `EpochState` and `Staking`.
* Dependency-tagged windows do not identify the node's type arguments.
* Relocation fields stay masked. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-bridge-records
export CARGO_TARGET_DIR=$PWD/work/target-alt-bridge RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && for f in release units8 units4 units5; do cargo +1.95.0 build --profile $f --offline --locked; done)
mkdir -p work/objs-alt-bridge
for f in release units8 units4 units5; do for o in $CARGO_TARGET_DIR/$f/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o; do b=$(basename $o); cp $o work/objs-alt-bridge/${b/_bin-/_bin-$f-}; done; done
python3 $p/census_str.py --verify --rebuild work/objs-alt-bridge
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```
