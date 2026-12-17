# RE-002 · hashbrown inserts paired with outside reserves

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static placement of the remaining four hashbrown inserts in the [Wave 4 census](../RE-002-node115-thinlto-wave4-census/). The unchanged [Alloy 2.5 harness](../RE-002-node115-thinlto-wave3-census/w3_alloy25/) emits the two original 410- and 424-byte source sections. The [linked archive](linked-code.bin) agrees on all 1,668 bytes, a gain of 47 bytes. The 12 independent displacements produce 13 byte differences when shifted by eight. All 143 alternate encodings fail. No comparison masks or trial placements are used.

## Independent observations

* Omit all four measured functions before looking for outside callers and vector references. Fifteen other FDEs agree on the 16-byte shuffle constant. Both compiled templates use the same constant.
* The inserts at 0x2a33340, 0x2a33940 and 0x3ed77f0 each have two outside callers. In both callers a nearby reserve path sets ecx to one and calls through the same slot. At least one caller in each pair explicitly moves the same table pointer to rdi for both operations. The [comparison](linked-comparison.json) records the sites and the three different slots.
* For the first two inserts the outside reserve bodies are three bytes longer than their compiler representatives. For the third, an alloy_eip7928 specialization matches the outside 1,738-byte reserve function at 0x143d5f0. Each reserve calls a particular 127-byte array hash. Compare all nine fixed-body copies of hash_one against both the shared seed and the corresponding array hash family, checking its long-input foldhash target in turn. This leaves one, one and two eligible copies. The nearer copy supplies the third placement.
* At 0x4ef8a10 a separate caller at 0x595ec00 passes a key copied in 16- and 4-byte parts. It also passes the same source pointer to a hash call and shifts the result right by 57. Find indirect reserve functions that call both the local capacity routine and that same hash twice. Their allocation strides are 20, 32 and 40 bytes. The compiler's insertion store independently identifies the 20-byte entry. Selecting the 40-byte table in the same caller would be wrong.
* The final pair of outside helpers has lengths 325 and 1,265 versus the compiler's 106 and 820. Their exact source identities remain open. Only the four measured callers receive credit. The original Cargo graph, other hashbrown code, outside helpers and whole ELF remain separate questions.

## Offline replay

Use the [Alloy replay](../RE-002-node115-hashbrown-alloy-link/README.md#offline-replay) through its Cargo build with Rust 1.95.0. Continue from the repository root in the same shell with Python 3.11+, pyelftools 0.33 and Capstone 5.0.7. Two independent builds produced identical reports. The published crates retain their original licenses. No captured binary or harness executable was run.

```sh
p=research/work-items/RE-002-node115-hashbrown-insert-link
python3 -B "$p/rebuild.py" "$tmp/baseline.json" "$tmp/build/$target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
