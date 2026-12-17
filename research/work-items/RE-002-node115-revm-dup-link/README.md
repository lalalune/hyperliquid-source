# RE-002 · Short revm stack duplications

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All twelve previously unregistered 58-byte FDEs for DUP1 through DUP4 match the named [revm-interpreter 41.0.0](https://crates.io/crates/revm-interpreter/41.0.0) methods with no relocation or mask. The raw archive contains 696 compiler bytes in ascending address order. The result establishes those caller bodies and the disjoint table references. It does not establish the exact crate release, host types, runtime behavior or whole binary.

## Dispatch proof

The [Wave 3](../RE-002-node115-thinlto-wave3-census/) harness with the pinned [comparison build](../RE-002-node115-ruint-text-link/) emits sixteen complete `instructions::stack::dup` monomorphizations. The initial qword length load, subtraction of depth from length and unsigned compare against 1023 minus depth identify the specialization. The first four use short displacements for the two source loads. Depth four uses offsets −128 and −112. The [earlier stack copy](../RE-001-node115-stack-copy/) at `0x2995ab0` is depth two.

For every PUSH1 through PUSH32, DUP5 through DUP16 and SWAP1 through SWAP16 slot, the replay validates the [Wave 18](../RE-002-node115-revm-alloy-wave18-census/) named compiler bytes, full FDE and RELATIVE relocation. DUP5 through DUP16 also require the correct compiled depth. Intersecting possible bases across these 60 distinct neighbors selects five tables **before** reading the four measured entries. Each table points to the depth predicted by the opcode in all four cases.

| Table base | DUP1 | DUP2 | DUP3 | DUP4 |
| --- | --- | --- | --- | --- |
| 0x6441210 and 0x6441f00 | 0x2995bf0 | 0x2995ab0 | 0x2995cb0 | 0x2995af0 |
| 0x6485ef8 and 0x6486c60 | 0x43321c0 | 0x4332000 | 0x4331f40 | 0x4332200 |
| 0x649eea0 | 0x50b4810 | 0x50b49d0 | 0x50b4a90 | 0x50b4950 |

These twenty references cover exactly the three text copies of each compiled method. Six bytes of int3 alignment follow each body. Advancing each destination by one gives 684 byte differences across the twelve bodies. Each of the 36 comparisons against a different short depth fails, for 144 differences. Neighboring methods, table bytes and repeated references receive no additional credit.

## Replay

Use Rust 1.95.0, Python 3.11+, pyelftools 0.33, GNU patch and the offline crate cache. Follow the [ruint text replay](../RE-002-node115-ruint-text-link/README.md#offline-replay) through its Wave 3 Cargo build in each of two fresh roots. Keep the same shell variables and finish with these commands. No captured executable runs.

```sh
packet=$r-revm-dup-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e8fba7168dcb004575c2aed553214b9ecfda1c14:research/byte-windows.json > "$tmp/registry.json"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/w3/$target/release/deps" "$tmp/w3_revm41"
```
