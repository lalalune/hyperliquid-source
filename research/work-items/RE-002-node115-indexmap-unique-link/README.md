# RE-002 · IndexMap unique insertion

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Four complete [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) insertions now match without masks. The public indexmap 2.10.0 and hashbrown 0.15.2 build reproduces all four original unlinked bodies and field layouts. Placement raises the raw count from 3,968 to 4,248 matching bytes. All 72 field predictions agree, shifting them by eight changes 79 bytes, and all 367 alternate placements fail.

## Placement evidence

Each caller has a single fixed-byte match for its compiled `reserve_rehash` destination and a unique dynamic slot. The scan excludes all Wave 20 IndexMap unique insertion, full insertion and swap removal bodies before gathering references. Each inferred address is checked against the complete target FDE **after** prediction.

* Three or four outside FDEs per row share the reserve slot, a preceding call through the same compatible `grow_one` slot and six validated hashbrown source locations. All pairs occupy adjacent slots. Adjacency alone is insufficient because identical grow functions occur in multiple slots.
* Independently, both neighboring insertion FDEs in each local cluster use a single `finish_grow` twice. They agree across the measured body on the same 233-byte compiled candidate and the same six source descriptors. The cluster at `0x3ec6270` uses `0x43bd550`. The cluster at `0x4ef54c0` uses `0x5963650`. Panic and unwind calls use the existing independent core and import checks.
* The two rows with payload drops each have three outside witnesses. All three cleanup calls in the one witness with the local source descriptors agree. Another witness in each group also repeats a local destination three times. The distant `0x4eee730` insertion splits the calls across two targets. The report retains both as rejected controls. The 93-byte artificial E5 cleanup differs from the 194- and 362-byte helpers. No helper body, outside insertion or generic type identity is credited.

The remaining nine unique insertions, complete dependencies and whole binary remain open. There are no trial claims.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Use the following final commands in each run. The archive argument retains the shared interface. No captured executable runs.

```sh
packet=research/work-items/RE-002-node115-indexmap-unique-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
