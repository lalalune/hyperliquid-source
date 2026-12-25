# RE-009 / abci: Hyperliquidity ensure-orders gate, three copies

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and
locally built Rust only. MIT.

## Result

[ensure.rs](ensure.rs), built by [build.sh](build.sh) with Rust 1.95.0 against the locked
[dependency harness](harness/Cargo.toml), reproduces three FDE bodies byte for byte outside
relocation fields. [verify.py](verify.py) checks extents, bytes, every relocation destination
and the constants they reach; [records.json](records.json) and [bodies.bin](bodies.bin) hold the
result. Raw log: [offline.log](offline.log).

| Start | End | Bytes | Work callee | Timed run |
| --- | --- | ---: | --- | --- |
| 0x2d1d600 | 0x2d1d876 | 630 | 0x2d1d880 | 0x2c7e0b0 |
| 0x5185200 | 0x5185476 | 630 | 0x51866a0 | 0x5617ba0 |
| 0x5185480 | 0x51856f6 | 630 | 0x5185700 | 0x5617780 |

Total 3 windows, 1,890 bytes, 1,742 raw-equal, 0 differences outside relocation fields.
None was registered before this packet.

## What the code does, observed

- Self is the struct whose serializer writes spot_to_range then ensure_order_bucket_guard
  at 0x2d1f980 and 0x5188d10: an L1Map at +0, BucketGuard bucket_millis at +0x20 and last_bucket at +0x28.
- The third argument holds a NaiveDateTime at +0x60 and the spot user-state IndexMap at +0x3f0.
  The body looks up the user of twenty 0xff bytes with IndexMap get 0x4716cc0, falls back to a
  LazyLock default at 0x64fd958 whose Once word is 0x64fd9a8, and looks up token 0 in its balance
  L1Map: the B-tree loop is inline, the ring search is 0x45584b0. The result is not used afterwards.
- A nonzero fifth argument calls the work function directly with the first four arguments.
- Otherwise it computes unix milliseconds floored at zero, divides by the NonZero bucket_millis,
  advances last_bucket when the quotient is larger, and passes a BucketDecision with name
  hyperliquidity_ensure_orders, 0.03 and 0.05 to the timed run of
  [RE-001-node115-foundation-bucket-run](../RE-001-node115-foundation-bucket-run/README.md).

## Inferences and stand-ins

- The user key and token key are short-lived by-value temporaries; a promoted constant key or
  let-bound keys give 617 and 633 bytes, see variant.py in the log.
- The decision stores due before the two f64 settings. That order comes from declaring due
  second in BucketDecision; the layout is unchanged. build.sh derives a packet-local timed.rs from
  src/node115-base/src/bucket_guard/timed.rs with that one move; the shared declaration order
  gives 12 differing bytes. The shared file is not changed here because RE-012 packets build
  BucketDecision literals from it and would need re-verification.
- Not reconstructed: the IndexMap lookup, the ring search, the work functions and the user-state
  type beyond its first field. They are opaque stand-ins in ensure.rs; their relocations are masked
  and their destinations recorded. The names Hyperliquidity, Ctx, Exchange and Book are descriptive,
  not recovered symbols.
- Component abci, matching the serializers of the same struct. No gate change.

## Replay

    python3 -B research/work-items/RE-009-i3923-hyperliquidity-ensure-orders-115/verify.py --rebuild --self-test
    python3 -B research/work-items/RE-009-i3923-hyperliquidity-ensure-orders-115/variant.py
