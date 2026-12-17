# RE-006 #3915 · Orderbook spot and outcome round trips

Node #115 Linux x86-64 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7866cffb90d4575e315bbed634beef16c34b4cb6.

## Evidence

Change types: non-ui

Proof of change: At the asset-entry baseline the caller had to supply a
spot hit or miss. Independent Rust at
src/node115-order-group-admission/src/conversion/spot.rs implements
Lookup for &SpotRegistry. Registry::admit_asset now accepts that table
directly and propagates two distinct bounds errors before numeric work.
The closure adapter retains the earlier injected fixtures.

Observed ELF VAs, executable offset VA minus 4096. See offline.log for
full FDEs and raw instructions of the four helpers. At 0x46aac29 the
resolver calls 0x46aa570. Below 100000000 it checks market bounds and
passes the first token (stride 32) through slot 0x64e4ec8 to 0x3c07600.
The ordered set hit returns one. Token association returns one or two
even if the referenced outcome is missing. Only zero passes 0x46aa5bb.
On immutable tables the second lookup must then miss, leaving the same
market ID. Rust elides this redundant second lookup.

For larger keys the high half of unsigned multiply and shift at
0x46aa5ca..0x46aa5de give the quotient by ten after removing 100000000.
Only remainders zero and one select +24 or +56 in the 160-byte row.
0x46aa6d8 checks token bounds. The 344-byte token row supplies a vector
at +88/+96 whose length must equal one. Market bounds at 0x46aac4f
precede the reverse call via 0x64e5a60 to 0x3c087b0. This uses the
market's first token, which may differ from the forward token. The
first side wins duplicate membership. Tags >=2 retain the market ID.
Otherwise saturating decimal reconstruction produces the comparison
value at 0x46aacc0. Only equality reaches the spot success stores.
The caller at 0x517b7b3 converts that success to a local 0x67. A miss
copies 0x195 and scratch. Table names and logical maps are inferences.

## Reproduce

Test results: From repository root, Linux x86-64, rustc 1.95.0.

```sh
p=research/work-items/RE-010-node115-order-group-admission
for item in spot-roundtrip asset-entry row-admission; do
    bash "$p/$item/check.sh" || exit 1
done
cargo fmt --manifest-path src/node115-order-group-admission/Cargo.toml -- --check
```

Runtime logs: offline.log contains compiler, target and source hashes,
22 passing tests and 31104 static comparisons per debug/release profile.
Compare resolved market or failure marker plus all 112 caller bytes.
2262 local 0x67, 26682 forwarded 0x195, 1728 token and 432 market
bounds exits (harness bytes a1/a2). Skipping exclusion, accepting dangling
links, accepting multiple markets or skipping reverse equality changes
432, 432, 30 or 2058 outputs respectively. Both sibling replays passed
6144 and 8064 cases per profile. Clippy, fmt and make verify passed.
make catalogue-check reported stale shared README.md, left unchanged.

The first Python comparison treated the Capstone multiplier as signed.
Original failure retained below. Interpreting the immediate as u64 for
the unsigned MUL corrected the oracle without changing Rust.

```text
AssertionError: (12984, '01e1f50500000000000000030000', 'fdffffffffffffffa2a2', 'ffffffffffffffff9501')
```

## Limits

Static projection only. No captured execution, normalization, new
dependency, native container identity, panic execution, code comparison
or gate request. Assumes valid immutable map structures and initialized
scratch. Hash probes, allocation and drop effects remain open. Next
connect the per-row path to 0x59316a0 across multiple assets, including
first-error termination and ownership of previously prepared rows.
