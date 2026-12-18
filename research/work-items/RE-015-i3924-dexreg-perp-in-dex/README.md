# RE-015 i3924: dex registry perp_in_dex helper (3 windows, 621 B)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **dex-registry**. Static analysis only; the node binary was never run.

## Result

`crate/` is the `RE-004-i3908-b19-wire-asset-and-scaled-product` harness (MIT, rustc 1.95.0, thin LTO, `l1` at 256
codegen units) with one new generic function `resolve::perp_in_dex<E: AssetTables>` and one new error variant (`0x174`).
Instance `E = Exchange` (dex table at `+0x7c0`) equals node FDEs `0x2c4eed0..0x2c4ef9f` and `0x55bb950..0x55bba1f`;
instance `E = Exchange2` (dex table at `+0x1330`) equals `0x55bba20..0x55bbaef` (207 B each). Each is equal outside
its single relocation field, the call through the GOT slot of `resolve::asset` `0x46aac00`, whose destination is
shown equal (0 unproven). `0x2c4eed0` and `0x55bb950` are the same code in two places; one compiled body is compared
with both.
The harness's own `asset_46aac00` stays exact (125 of 125 instructions) with the change.

```rust
pub fn perp_in_dex<E: AssetTables>(ex: &E, id: u32, dex: u64) -> Result<u64, L1Err> {
    let Asset::Perp(n) = asset_46aac00(id, ex.dexes(), ex.meta())? else { return Err(L1Err::SpotNotPerp) };
    if n / 10_000 != dex { return Err(L1Err::NoDex) }
    Ok(n)
}
```

Observed: a `match` with the `Spot` arm first compiles to a byte test of the tag (40 of 54 instructions); the
`let ... else` form gives the node's dword test and block order (54 of 54).

## Observations

- Arguments: `resolve::asset` gets the dex table at `+0x7c0` and the spot metadata at `+0x90` of the first argument.
- Callers: only `0x2c4d2f0` (calls `0x2c4eed0`) and its copy `0x55b8420` (calls `0x55bb950`), 4,040 B each, not
  registered; `0x55bba20` is called from `0x55b93f0` (4,040 B, not registered); `0x2c4d2f0` also calls the registered dex-registry pdi lookup `0x2c36770`. Hence component dex-registry.
  (Allocated to action-dispatch parts by address proximity only; `0x55bba20` was on part p02 and the lead list.)

## Unknowns

- Whether the node source is generic over the state, or two functions, is not observable; the generic form is ours.
- Error names `SpotNotPerp` (`0x174`) and `NoDex` (`0x156`), and the struct name `Exchange`, are ours; only the
  discriminants and offsets are observed.

Reproduce: `python3 research/work-items/RE-015-i3924-dexreg-perp-in-dex/verify.py --build`.
