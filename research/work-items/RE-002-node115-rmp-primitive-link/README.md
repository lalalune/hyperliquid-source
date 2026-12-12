# RE-002 · MessagePack numeric primitives and containers

[24 complete FDEs](linked-code.bin) match all 17,971 bytes of Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The original objects matched 16,885 bytes. The [switch evidence](../RE-002-node115-rmp-tables-link/) reached 16,980. This adds 991 equal bytes above the earlier switch placements. The [comparison](linked-comparison.json) retains the source and linked hashes of 22 JSON records, one standard library visitor and one record from the any_inner harness.

## Placement

The [identifier study](../RE-002-node115-rmp-identifier-link/) left 26 numeric decoders unresolved. Compile the original three harnesses and the any_num harness for its outside visitor templates. Recheck the original functions, FDEs, switches and relocation lists. The earlier [visitor census](../RE-002-node115-serde-core-visitor-defaults-census/census.py) only accepts Expected strings of at least four characters. This excludes primitive labels such as `i8` and `u64`.

Recover further external visitor candidates from compiler templates and the earlier two census archives. For the auxiliary search require equal instructions outside all five source relocations and exact unwind extents. Then check each Expected vtable's dynamic method slot, the named Unexpected GOT slot, Display thunk bytes, unique invalid-type template and compiler-qualified error constructor. No measured numeric decoder is a helper.

The [914 additional outside inputs](visitor-inputs.json) include 780 earlier JSON, 98 wave 20 A and 11 wave 5 records, plus 25 other FDE starts absent from `c1b3613e6`. Their five observed targets are inputs for this caller test. None receives raw credit here. Of the 914, 198 are direct destinations of these numeric decoders.

* For 15 callers the separate parent calling the numeric decoder also calls methods of the same visitor. Find a parent with a complete method group and one short-read descriptor. Prefer the nearest parent. Break helper ties by proximity to the caller. This does not require inferring a concrete application type.
* For nine primitives use the compiled Expected literal, the bool arm handled in line, or the five aligned floating-point conversion constants. Locate typed groups by the 25-byte formatter with a RIP-relative string load and immediate length. Select the closest complete group to the independent short-read descriptor. The direct Expected vtable can be a second copy pointing to the same formatter. The 798-byte unsigned 64-bit implementation also represents pointer-sized integers on this target. Restricting it to u64 selected the wrong vtable for `14b7aa0`; the local visitor group instead formats usize.
* The final comparison includes 254 PLT32, 74 PC32 and seven GOTPCREL fields without any masks. Adding eight to every destination rejects each placement, with 353 unequal control bytes.

Two prior IDs stay open. The parent of `3420490` exposes no complete unsigned method set. The parent of `4c24fb0` is in another compilation unit with no local complete visitor binding. Their original switch evidence stands.

## Offline replay

Follow the [shared-field builds](../RE-002-node115-rmp-inner-shared-link/README.md#offline-replay), retaining shell variables. Use Rust 1.95.0, Python 3.14, pyelftools 0.33, Capstone 5.0.7 and the cached locked crates. No compiled node or harness is run.

```sh
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/target" \
  --manifest-path "$r-rmp-serde-any-num-census/harness/Cargo.toml"
packet=$r-rmp-primitive-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show c1b3613e63b6a8a0184e3021f23a628e848be3bc:research/byte-windows.json > "$tmp/baseline.json"
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps" "$tmp/baseline.json"
```

The two independent build roots returned identical digests.

```text
403308651d110ea419b8142df7f38cfb4d7f98fec3de6ff355010a950225d2d5  linked-code.bin
48a0672665cadc07eba84efadc8db7647a32ac6d3298f72ba6097005e13fc633  linked-comparison.json
0c891d5e6a290a3894690fa6dca335267c5e3c5cde565f3b6a93efbebea225c6  visitor-inputs.json
```
