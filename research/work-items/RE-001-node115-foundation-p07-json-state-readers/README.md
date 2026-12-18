# Foundation part 07: serde_json SeqMap reader for HIP-3 deployer fee state (partial)

Question: does the duplicate-key `SeqMap` reader over `serde_json::de::SeqAccess` at
`0x4710780` (754 B, on the foundation-p07 part list) come from the same source as the
MessagePack readers in `RE-001-node115-foundation-p07-seqmap-rmp-readers`?

## Result (partial; no gate changes)

| Component | Dependency | Windows | Bytes | Raw-equal bytes |
| --- | --- | ---: | ---: | ---: |
| foundation | first-party | 1 | 754 | 668 |

`0x4710780` is equal, outside its recorded relocation fields, to
`SeqMap::<Perp, Hip3DeployerFeeState>::deserialize::Pairs::visit_seq`
over `SeqAccess::<IoRead::<BufReader::<File>>>` built from `harness/` with rustc 1.95.0,
features `second,lookups` (see `offline.log`). The census is restricted to the starts in
`plan.json` (key `only`), so matches of this build on the lists of other parts are not registered.

## Build

The harness is the `RE-010-alt-trading-state-json-trackers-and-value` crate
`alt_trading_json_w2`, merged with the type modules of the MessagePack packet (corrected
`FeeTrial` and `UserFeeState` layouts, `maps.rs` with `NonceSet` and
`Hip3DeployerFeeState`). Vendored crates only (`--offline`, no registry entries).

    cd harness
    RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" cargo +1.95.0 build --release --offline --features second,lookups
    python3 ../census.py --verify --rebuild TARGET_DIR/release/deps

## Negative results

* The same build gives near but unequal bodies for the other JSON readers on this list:
  `0x46ffae0` (Outcome map, 894 B against 852 B: the target keeps an unwind pad around the
  inlined drop of the entry vector), `0x47001b0` and `0x4700c60` (settled-question and
  settled-outcome maps: register choice and scheduling only), `0x46fefd0`
  (AbstractionCounters, 780 against 805 B). Builds with `value-drops` and without
  `lookups` are not closer.
* The struct reader `0x4052350` (AbstractionCounters over `StrRead`, 4,584 B) has the
  same length as ours but materializes six zero fields through `eax`; not registered.
