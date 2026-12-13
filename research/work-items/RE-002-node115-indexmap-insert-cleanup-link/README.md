# RE-002 · IndexMap insertion and payload cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Six [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) full insertion FDEs from indexmap 2.10.0 match all 7,362 bytes. The published source supplies 6,685 initially equal bytes. Independent placement of all 172 relocations leaves no masked bytes. Shifting each destination by eight changes 178 bytes. All 130 alternate placements for these six fail.

## Outside evidence

These eight insertions previously served as outside witnesses for [swap removal](../RE-002-node115-indexmap-swap-link/). This reconstruction excludes all 42 census swap removals and insertions together before looking for any destination. The earlier observations do not feed back into this proof. The [insertion grouping](../RE-002-node115-indexmap-insert-link/) places reserve helpers and location descriptors from matching outside calls on both sides. Each layout has one compatible rehash target and slot. An independent third group contains exactly one caller with each rehash slot and its paired grow slot.

| Bucket bytes | Outside caller | Rehash slot | Local caller → cleanup | Second caller → cleanup |
| --- | --- | --- | --- | --- |
| 96 | 0x4ee94e0 | 0x64e6390 | 0x26f2e90 → 0x26b7540 | 0x3eceff0 → 0x3ddde00 |
| 120 | 0x4ef1b70 | 0x64e6220 | 0x26ecd90 → 0x26b5090 | 0x3ecdeb0 → 0x3ddda50 |
| 160 | 0x4ef2c10 | 0x64e6330 | 0x26f1600 → 0x26b4d00 | 0x3ecc570 → 0x3ddd9f0 |

The third group gives the cleanup shape independently. Five and six other local insertions have three identical direct tail destinations each. The candidate region consists of every outside FDE up to 256 bytes within 32 KiB of three or more such destinations in its own group. The release offsets, ordered indirect slots and nested call counts select one local candidate per row. The final two nested calls for 120 agree with the single nested cleanup for 96 at both sites. Inlining varies, including the 105- and 213-byte cleanup functions for 120. The generic payloads from the harness produce different cleanup bodies. Their unlinked lengths and digests are retained in `synthetic`. There is no helper body or payload identity claim.

## Separate trial

At bucket size 192 the third caller `0x4ef3ab0` uses `0x64e62a0` and two otherwise indistinguishable cleanup signatures. Stack and loaded-pointer arguments go to the lower and higher function respectively. Transferring this ordering predicts all 2,120 bytes at `0x26eefc0` and `0x3ece410`, with 60 relocations and 61 bytes changed in the shift control. All 46 alternate fields fail. There is no independent reason the two local pairs must follow that ordering. Both trial FDEs remain uncredited in separate reports. Other insertions, whole dependencies and the node remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Run the following in each root. Only static comparison is performed.

```sh
packet=research/work-items/RE-002-node115-indexmap-insert-cleanup-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
