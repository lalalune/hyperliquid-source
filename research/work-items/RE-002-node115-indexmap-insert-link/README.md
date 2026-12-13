# RE-002 · IndexMap full insertion

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Six complete [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) callers match unmasked using the public indexmap 2.10.0 and hashbrown 0.15.2 build. Raw agreement increases from 5,583 to 6,178 bytes. All 150 fields agree. Shifting each destination by eight changes 157 bytes. All 68 alternate placements fail.

## Independent placements

The binary has several compatible `reserve_rehash` and `grow_one` slots. A reference scan excludes **all** 20 Wave 20 full insertions, 13 unique insertions and nine swap removals. It groups outside callers by their direct `try_reserve_exact` and `reserve_exact` targets. Each measured function has matching group and location evidence on both sides. These determine its reserve calls and eleven source locations. Panic and import fields use the previous independent checks.

Only the first substantial group uses increasing adjacent slot pairs throughout its 22 outside witnesses. For four callers, intersecting each bracket's open interval with the compiled rehash candidate slots gives one answer each. The 951- and 1112-byte layouts repeat once each in the second group. The same pairs are unused in its 22 outside witnesses. The proof transfers those two unique assignments without using the measured bytes of either copy. Both 1026-byte layouts repeat twice in this second group. The evidence still permits either assignment at `0x3eccdb0` and `0x3ece840`. Both are recorded in `plans` with no prediction or credit.

| Caller(s) | Grow slot | Rehash slot | Independent outside call pair |
| --- | --- | --- | --- |
| 0x26eeb60, 0x3ed0c90 | 0x64e6288 | 0x64e6290 | 0x4ef04f0 |
| 0x26ef7b0 | 0x64e62b8 | 0x64e62c0 | 0x4eeb4c0 |
| 0x26f2ad0, 0x3ed0490 | 0x64e6378 | 0x64e6380 | 0x4ef2750 |
| 0x26f5330 | 0x64e63f8 | 0x64e6400 | 0x4eeab90 |

The third group supplies a disjoint witness for each pair. Both reserve calls in each source also provide the allocation layout. Alignment eight and the element sizes of 24, 48 and 64 agree with the corresponding outside grow bodies. The 24- and 48-byte layouts have shorter compiled grow helpers than the target, 48 bytes versus 100. Their distinct hashes and sizes remain explicit. No helper body, generic type identity or trial placement receives credit. Other insertions, the complete dependencies and the entire node remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Use the following final commands in each run. The archive argument retains the shared interface. No captured executable runs.

```sh
packet=research/work-items/RE-002-node115-indexmap-insert-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
