# RE-002 · IndexMap swap removal

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison against the [Wave 20 census](../RE-002-node115-wave20-vendored-deps-census/) using public indexmap 2.10.0 and hashbrown 0.15.2. The earlier 734-byte core placement is excluded.
All eight callers match without masks over 5,611 bytes, up from 5,077 directly equal before placement. The 136 fields all agree. Shifting them by eight changes 143 bytes. All 78 alternate cleanup destinations fail. There are no trial placements in the exact set.

## Identification

Each of four wrappers has a single compiled specialization whose core call resolves to one of the four measured core section hashes. Each core's copy sizes and addressing give the bucket stride. The 96-byte case uses a scale of three and shift of five. The 120-byte case uses multiplication by 120. The large cases use repeated copy lengths of 160 and 192. All eight original source bodies and relocation layouts survive the version change. Symbol spelling can differ from the prior representative.

The descriptor scan excludes these eight complete FDEs and the previous 734-byte removal. Both bracketing references for hashbrown line 1886 establish a common descriptor group. Separate panic argument references in that group agree on the literal. The remaining placements use independently identified imports, panic slots and fixed helper layouts. No measured relocation bytes select a destination.

## Cleanup calls

A first estimate using the closest group of scalar cleanups leaves five callers incomplete. `initial-partial-*` retains their bytes and the five rejected predictions. The revision uses calls from eight **outside** insertion FDEs. A rebuilt `insert_full` with each stride has two compatible target copies. The complete nonrelocation bytes, extents, original hashes, field layouts and source locations are checked. One copy per stride shares the caller descriptor group. Each source has three calls to the same compiler-emitted payload cleanup symbol and section hash as its removal pair.

| Bucket bytes | Local insertion | Comparison insertion | Stack cleanup |
| ---: | --- | --- | --- |
| 96 | 0x3eceff0 | 0x26f2e90 | 0x3ddde00 |
| 120 | 0x3ecdeb0 | 0x26ecd90 | 0x3ddda50 |
| 160 | 0x3ecc570 | 0x26f1600 | 0x3ddd9f0 |
| 192 | 0x3ece410 | 0x26eefc0 | 0x3ddce60 |

For 96, 120 and 160, all three insertion calls agree within each FDE. At 192 the call taking a stack address and the two taking loaded pointers consistently split across distinct 117-byte helpers in **both** groups. In the local copy the other two reach `0x3dddd80`. Each removal site directly materializes a stack address in RDI, selecting the first insertion role before comparison. These calls establish placements only. The probe's artificial `Big` and `E5` payload cleanups differ in length and digest from the targets. The outside insertions, cleanup bodies and underlying application types receive no credit. Full dependency recovery and whole-node equivalence remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build with two fresh roots. Use the following final commands in each run. The archive argument retains the shared interface. No captured executable runs.

```sh
packet=research/work-items/RE-002-node115-indexmap-swap-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
