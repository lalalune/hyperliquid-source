# RE-002 · Wave 4 hashbrown and the foldhash global seed

Static comparison of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The inputs are the [original Wave 4 census](../RE-002-node115-thinlto-wave4-census/) and the locked [ruint text experiment](../RE-002-node115-ruint-text-link/) built from published crates under their upstream licenses. The scratch Cargo graph contains hashbrown 0.12.3, 0.15.5, 0.17.2 and foldhash 0.2.0. These experiments leave the node's original Cargo graph unknown.

| Functions | Complete FDEs | Before linking | Exact bytes |
| --- | ---: | ---: | ---: |
| RawTable drop | 8 | 1,980 | 2,040 |
| HashMap get_mut | 5 | 1,321 | 1,340 |
| HashMap remove | 2 | 744 | 752 |

The [linked archive](linked-code.bin) matches all 4,132 bytes in these 15 functions, an improvement of 87 bytes. All 23 placements are independent. The comparison applies no masks. Advancing every destination by eight changes 23 bytes. Across the 17 tests all 75 alternate destinations fail, including the other 24 vector aliases in each insert. The complete FDEs preserve their original registry IDs. There is no first-party or additional helper credit.

## Witnesses and remaining differences

* Require complete source sections and identical original relocation layouts against the independently built revm_handler and revm_context_interface code generation units. Resolve the two named deallocator calls in each drop through the earlier jemalloc census and the unique GOT slot.
* Identify two outside functions by complete FDE extent and every compiler-fixed byte. The 82-byte foldhash GlobalSeed::init_slow at 0x1770b40 calls the 248-byte generate_global_seed at 0x1770ba0. Both functions reference the same named 56-byte seed in the source object. Their independent references at offsets 17 and 47 both point to slot 0x64dfa78. Its unique RELATIVE points to 0x64ffe90 in zero-initialized storage at the source alignment. This proves placement of the references. It reveals no runtime seed.
* For the two 603-byte inserts, exclude all 17 measured FDEs before searching for the source shufpd opcode, immediate and 16-byte constant. Fifteen other FDEs disassemble to that instruction and agree on one copy at 0x450790. This resolves a second field after the seed.
* The [partial comparison](partial-comparison.json) records the rejected predictions at offset 562. The compiler's 1,083-byte reserve_rehash helper matches the fixed bytes of one function at 0x5be12a0. Its GOT slot 0x64ec280 fails in both inserts. Each improves from 591 to 599 of 603 matching bytes. Neither counts as an exact body. No measured field was used to select its own destination.

## Offline replay

Use the [ruint text replay](../RE-002-node115-ruint-text-link/README.md#offline-replay) through the build of the patched W3 harness with Rust 1.95.0. In the same shell, from the repository root with Python 3.11+, pyelftools 0.33 and Capstone 5.0.7, run the following. Two separate builds gave identical output. The node and harness remain unexecuted.

```sh
p=research/work-items/RE-002-node115-hashbrown-seed-link
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/baseline.json"
python3 -B "$p/rebuild.py" "$tmp/baseline.json" "$tmp/w3_revm41/Cargo.lock" "$tmp/w3/$target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
