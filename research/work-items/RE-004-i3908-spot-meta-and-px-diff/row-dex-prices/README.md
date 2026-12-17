# RE-004 #3908 · DEX selection for native price admission

Assets, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2594ac7e681800af29a759b845cab394f60a8d3d. Independent MIT Rust in
src/node115-assets/src/perp_admission/registry.rs and its parent module.

## Reproduce

From root with work/ present. Versions and input digest in offline.log.
Only offline Cargo builds and reconstructed Rust run. The driver links
the existing order-group-admission spot lookup for the test only.

~~~sh
q=research/work-items/RE-004-i3908-spot-meta-and-px-diff/row-dex-prices
python3 -B "$q/prove.py" >work/dex3908.log
cmp work/dex3908.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: admit_wire_prices ignored +32 and required a separately
selected internal asset. admit_row_prices binds the row to both precision
and margin table, returning the resolved asset with converted quantities.
For 50000001 lots at 100000 the two synthetic rows alternate success and
0x6c across DEXes. A short DEX list gives 0x64 before owner checks.

Runtime logs: offline.log pins both complete ELF FDEs by SHA, lists the
resolver bytes and focused caller instructions. 0x28946cc loads ESI from
+32. 0x2894703 via 0x64e5b38 supplies the DEX vector at +0x7c0.
0x46aacdb..0x46aad08 partitions unsigned IDs, then a reciprocal multiply
and shift select the 0x510-stride entry. 0x46aadc1 checks the remainder.
The caller reloads the internal ID from stack +0x70, checks owner, then
stored PDI and precision. Spot success becomes 0x67, failure remains
0x195. See RE-010-node115-order-group-admission/spot-roundtrip for the
injected forward/reverse projection and tier-admission for cap evidence.

## Implementation and comparison

Test results: 59950/59950 static witnesses in each locked offline debug
and release build, including every reachable PDI, missing local and DEX,
spot/outcome cutovers and u32 max. XOR 2 at +32 changes all results.
The first negative run exposed an unhandled 0x63 in the driver when
an absent local became valid with different precision. Replay encodes
that band error. make catalogue-check reports stale shared README.md.

## Results and limitations

Names inferred. Valid decoded flags and metadata, logical state callbacks,
account and halt success assumed. No native error padding, allocation,
byte comparison, masks, registration or gate claim. Next test the
0x2753840 pre-client quantity and halt ordering across the three callers.
