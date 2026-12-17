# RE-002 · Wave 4 hashbrown capacity wrappers

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison of three 325-byte RawTable::with_capacity_in bodies from the [Wave 4 census](../RE-002-node115-thinlto-wave4-census/). The [IndexMap 2.10 scratch build](../RE-002-node115-indexmap-version-link/) emits the same unlinked section and relocation layout from the published hashbrown 0.15.2 package. Upstream licenses apply.

[All 975 linked bytes](linked-code.bin) agree with no masking, an improvement of 79 bytes in three complete FDEs. Every one of the 21 PC-relative fields has an independent prediction. Advancing all destinations by eight changes 23 bytes and all 444 tested alternate displacements fail.

* Exclude every Wave 4 hashbrown FDE before scanning for external uses. Match the source overflow message, hashbrown 0.15.2 file, line 35 and column 40 against vendor descriptors and an outside call to the independently verified panic_fmt slot. The nearest preceding qualifying panic sequence within 16 KiB identifies a different pair of message and location copies for each capacity wrapper.
* The empty marker is sixteen 0xff bytes. The image contains 2,134 matches, 141 at the source alignment. The separate sysroot hashbrown 0.16.1 FDE at 0x3ec4290 references its own line 37 capacity panic and then loads a pointer to an aligned empty group with the compiler's same lea rbx instruction. Its outside reference at 0x3ec4302 selects 0x450150 before any measured field is compared.
* The named malloc, memset, panic and allocation error slots use the earlier [reserve replay](../RE-002-node115-hashbrown-reserve-link/). The [comparison](linked-comparison.json) retains every location witness, all aligned alternatives and byte hashes. There are no trial placements or additional helper, first-party or version-identity claims.

## Offline replay

Use the [IndexMap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the five locked Cargo builds. Continue from the repository root in the same shell with Rust 1.95.0, Python 3.11+, pyelftools 0.33 and Capstone 5.0.7. Both independent build roots return identical output. The node and harnesses were not run.

```sh
p=research/work-items/RE-002-node115-hashbrown-capacity-link
python3 -B "$p/rebuild.py" "$tmp/registry.json" "$tmp/harness/Cargo.lock" "$tmp/build/$target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
