# RE-002 · IndexMap unique insertion payloads

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Four complete [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) insertion FDEs agree byte for byte with the linked indexmap 2.10.0 and hashbrown 0.15.2 probes. Raw agreement rises from 4,148 to 4,432 bytes. All 73 address fields agree. A shift of eight changes 75 bytes. All 390 alternate placements fail.

| Caller | Length | Grow slot | Rehash slot | Cleanup |
| --- | --- | --- | --- | --- |
| 0x3ec7a90 | 1141 | 0x64e6338 | 0x64e6340 | 0x3ddd4f0 |
| 0x3ec8f90 | 1141 | 0x64e6248 | 0x64e6250 | 0x3ddd730 |
| 0x4ef58a0 | 1009 | 0x64e6238 | 0x64e6240 | none |
| 0x4ef5ca0 | 1141 | 0x64e6338 | 0x64e6340 | 0x4e51660 |

## Independent selection

The replay excludes all 42 registered insertions and removals from every reference scan. For each measured body the nearest two outside insertion functions with repeated compatible `finish_grow` calls agree on a target. Outside functions on both sides agree with them on six source locations. For `0x3ec8f90` the two finish witnesses precede the caller, and the following full insertion `0x3ec9b40` confirms the same six locations.

For a 112-byte bucket, source comparison alone permits two rehash helpers. Separate callers associate each with a specific paired grow slot and local cleanup family. The payloads distinguish these independent groups.

* At `0x4717fb0` and `0x582c1a0` the caller initializes two empty buffers and uses a 112-byte stride. Twelve and three outside call sites, respectively, pass the resulting pointer into `0x3ccabb0` or `0x4dc9f80`. These functions test signed negation overflow on the first word and access the header at offset 24. Only the cleanup paired with `0x64e6340` shares this sentinel test and header layout.
* At `0x4483bb0` the caller initializes thread-local hash state and contains the same control-byte allocation arithmetic as the cleanup paired with `0x64e6250`. The other candidate uses the sentinel layout.
* The 1009-byte insertion has no payload cleanup. Of three candidate rehash slots only `0x64e6240` has no cleanup transfers in any of its paired outside witnesses. The two alternatives have distinct direct cleanup pairs.

The 1141-byte probe uses a synthetic payload. Its cleanup length and digest differ from the target functions and remain explicit in the comparison. Only the callers earn credit. Concrete payload identities, other callers and whole dependencies remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Run the following in each root. No captured code executes.

```sh
packet=research/work-items/RE-002-node115-indexmap-unique-payload-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
