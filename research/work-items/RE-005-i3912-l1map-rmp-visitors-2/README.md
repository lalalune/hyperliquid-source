# More MessagePack visitors of `L1Map` in the second crate copy (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only. Follow-up to [RE-005-i3912-l1map-rmp-visitors](../RE-005-i3912-l1map-rmp-visitors/README.md), which
found why the visitors at `0x596…–0x59c…` are four bytes shorter than their first-copy twins: the row vector is
allocated by a helper of another module (`harness/l/src/prealloc.rs`). Owner component: `foundation`.

## Change

The harness is a copy of [RE-002-node115-serde-family-b](../RE-002-node115-serde-family-b/README.md), whose types cover
more of the state, with two changes:

- both `L1Map` visitors take their vector from `prealloc::rows_with_hint`, as in the first packet;
- `harness/l/src/maps.rs` instantiates `L1Map<K, V>` for the key and value pairs still missing, with five
  types of my own: `BridgeValidator` and `L1TxHash` (32-byte hash newtypes), `UnvalidatedKeyword` (a `String`
  newtype), `FirewallEntry` and `Delegation`.

## Result

`visitors.py` is that of the first packet, reading the crate name from `plan.json`. Windows of the first packet are skipped.

| Component | Windows | Bytes | Raw-equal bytes |
| --- | ---: | ---: | ---: |
| `foundation` | 49 | 39,412 | 37,102 |

34 are `visit_map`, 15 `visit_seq`, on 47 compiled bodies. All are newly registered. 30 (25,306 B) are on the list of
action-wire part 5; the other 19 are copies of the same shape on other lists.

Follow-up 2026-12-19: `StakingLink` in `harness/l/src/small.rs` now has the three #115 variants `Requested`,
`TradingUser`, `StakingUser` (names read from the variant table at 0x64a6da8; fields as in RE-008-i3928-staking-rmp-low).
The old four-variant stand-in passed 4 as the variant count. Two new windows, `0x596e320` (850 B, 801 raw-equal) and its
copy `0x5996210` (847 B, 813 raw-equal), `L1Map<User, StakingLink>` visitors. The 49 earlier bodies are unchanged.
Packet now 51 windows, 41,109 B, 38,716 B raw-equal.

## Limits

- The body fixes the row layout, the drop glue calls and the key newtype names. It does not always fix the value type.
  In these windows the value type is a stand-in of the same layout: `0x596d730` (`Delegation`, field names unknown),
  `0x597b3f0` and `0x59b2cb0` (a two-byte value, here `Option<StarUserState>`), `0x597f730` and `0x59a9f70`
  (`Vec<DelayedAction>`; one callee has another size). Labels say other value types of the layout are possible.
- 6 windows have a direct callee of another size (`callee_sizes` in `census.json`); 43 have none.
- The final link of `family_b_bin` fails on the jemalloc symbols (`_rjem_malloc` and others), as in the family-b
  harness. The post-ThinLTO objects compared here are written before it.
- Not included: six `L1Map` visitors over serde `Content` (`SeqDeserializer`) that this build also matches
  (`0x27d6540` `0x377adc0` `0x379ac40` `0x37adb90` `0x5998b70` `0x59b16e0`), and 279 other functions
  (struct visitors and drop glue). They belong to other parts.
- Relocation fields stay masked. No gate changes.

## Replay

```sh
P=research/work-items/RE-005-i3912-l1map-rmp-visitors-2
export CARGO_TARGET_DIR=$PWD/work/target-l1map-rmp-2 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $P/harness && cargo +1.95.0 build --release --offline --locked --features rmp) || true   # the final link fails, see Limits
python3 $P/visitors.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -m unittest tests.test_l1map_rmp_visitors_2_115
```
