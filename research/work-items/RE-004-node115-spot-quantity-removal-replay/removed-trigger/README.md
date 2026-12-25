# RE-004 #3908 — Scale a removed spot trigger directly

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 50a07c848f3b4a1272368381ae9bf32ff0fd70c0. Static ELF VAs.

## Reproduce

At repository root on Linux x86-64 with work/ present

```sh
q=research/work-items/RE-004-node115-spot-quantity-removal-replay/removed-trigger
bash "$q/run.sh" >work/trigger25
cmp work/trigger25 "$q/offline.log"
python3 -B research/work-items/RE-004-node115-spot-twap-view-units/verify.py
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

## Evidence

The signal FDE [0x2d32af0,0x2d32dde) calls [0x2a80cb0,0x2a8113f)
at 0x2d32c5f on first-store success. See offline.log for the raw
instructions, compiler options via run.sh, input stream hash and sample.
The converter loads side +8 at 0x2a80cdb, lots +24, seconds +32,
optional price +40 and stored milliseconds +56. The first price
starts at zero offset. The interpreted converter returns both price
fields scaled by quote decimals minus base size decimals even when
the optional price is absent. An underflow stops conversion.

## Implementation and comparison

Previously the crate exposed this view through a batch record with a
tag filter, a masked side and a fresh clock. In
src/node115-spot-scalar-conversions/src, indexed.rs now consumes
the 88-byte removal result, sharing trigger_scalars in lib.rs with
the batch route. The caller must exclude miss marker 2.
Side 255 is a synthetic byte-preservation control only.

The view-units interpreter supplies the expected fields from target
instructions with stubbed lookup, formatting, allocation and panic
boundaries. No captured execution. Two optimized Rust builds agreed
on all 81 cases including 63 normal, 12 token stops, 3 scale stops and
3 pair stops. Tests compare exact binary64 bits, zero reserve, flags,
stored user and timestamp. Mutated side, first price and timestamp
were rejected. The existing 2078-case replay passed with 20 mutations
rejected. Crate tests passed. make verify failed on the unrelated
tools/gas_auction_price.py packet digest.

## Results and limitations

This extends the callable domain. No new body comparison, normalization,
registration or gate. Lookup fixtures use empty links. Unit names
are inferred. Next join both removal outcomes to the signal journal
and check the two independent user fields.
