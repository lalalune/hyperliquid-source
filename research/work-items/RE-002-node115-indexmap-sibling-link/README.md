# RE-002 · Distinguishing the last two full insertions

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The two remaining [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) full insertion callers match 2,052 raw bytes after independent placement of 52 fields. Original unlinked agreement was 1,849 bytes. Shifting all destinations by eight changes 55 bytes. All 16 alternate field placements fail.

## Outside caller evidence

The [first comparison](../RE-002-node115-indexmap-insert-link/) left two possible grow and rehash pairs for the same compiled 1026-byte function. The replay reconstructs those choices from the licensed indexmap 2.10.0 build. It excludes all 42 census insertion and removal bodies from outside scans.

The first run places the two distinct pairs from the surrounding ordered slots. The third run uses both pairs in other insertion functions. In each of three runs, each insertion has exactly one outside path in which its caller also invokes a 3186-byte sibling before the insertion. In the first run that path passes through a 390-byte wrapper. All six siblings have identical fixed bytes when only the listed RIP displacements and immediate call displacements are removed. Of all their indirect calls, only offset 170 changes slots. This grouping step is restricted to external evidence. No caller bytes are masked for acceptance.

| Slot at sibling +170 | First insertion / sibling | Third insertion / sibling | Measured insertion / sibling | Grow / rehash |
| --- | --- | --- | --- | --- |
| 0x64e2ea8 | 0x26ef7b0 / 0x1956cc0 | 0x4eeb4c0 / 0x4b60420 | 0x3ece840 / 0x3261820 | 0x64e62b8 / 0x64e62c0 |
| 0x64e3230 | 0x26f5330 / 0x19b3750 | 0x4eeab90 / 0x4b53940 | 0x3eccdb0 / 0x3353ce0 | 0x64e63f8 / 0x64e6400 |

The first and third runs give the same one-to-one mapping independently. Another pair of outside parents confirms the distinction without the 3186-byte functions. The slot targets are two 707-byte functions. Each invokes one of the 121-byte siblings twice, at offsets 424 and 697. Corresponding secondary callers `0x4711300` and `0x46f9a00` invoke that same short sibling before the measured insertion. Both paths must agree.

Only the two callers receive credit. Other helper bodies, payload types, original dependency versions and whole-library equivalence remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Run the following in each root. No captured executable runs.

```sh
packet=research/work-items/RE-002-node115-indexmap-sibling-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
