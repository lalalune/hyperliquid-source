# RE-001 · Local worker count and Rayon pool creation

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This follows the pool edge left open in [RE-008](../RE-008-slow-abci-engine-115/README.md). Static inspection and tests of locally rebuilt code only.

## Sizing

The caller at `0x564969d..0x56496b9` supplies 3 and 16 and the label `SlowAbciThreadPool::new`. Its GOT entry `0x64e1210` resolves to `0x1563a60`. The callee does not read the label before clobbering those registers. No worker name is inferred.

* `0x1563a6f` calls the available-parallelism routine. On error the code drops the I/O error and uses zero. On success `0x1563a8e` halves the count with an unsigned shift.
* `0x1563a91..0x1563aad` orders the two limits with conditional moves. It picks the upper limit when half the count exceeds it and the lower limit when the count after halving is smaller. Thus 31 reported CPUs give 15 workers, and 32 give 16. Failure gives 3 at this caller.
* The next check uses the [cached argument string](../RE-001-node115-foundation-build-mode/README.md) at `0x64f01c0`. At `0x1563ab7` a compare and add-with-carry raise zero to one even for two zero limits. The builder receives this count at +16. At `0x1512616` the registry calls `0x14fcb60`, whose nonzero fast path returns that field before any environment lookup.
* The returned tag 3 is the only success path. The failure location is `base/src/u.rs:574:68`. Its vtable at `0x63fe8c0` points to the 15-byte error destructor and the 177-byte Debug routine emitting `ThreadPoolBuildError` and its `kind` field. Both match. The registry assertion at `0x1513375` points to rayon-core's `registry.rs:704:13`. Version 1.12.1 reproduces this location, while the target path does not name a version.

## Evidence and limits

[The production policy](../../../src/node115-base/src/worker_pool.rs) takes a builder and unwraps its result. [The replay](lib.rs) uses a local Rayon pool. The adapter repeats the nonzero floor at the builder call. It has no additional effect on the requested count. Without it the same-size build emitted stores in a different order. The pointer reference keeps the I/O destructor ABI visible.

The complete 337-byte constructor matches with 277 bytes equal before masking. Two new core dependencies add 24 bytes. Five more dependencies are rechecked. [Records](records.json) and [raw source bodies](rebuilt.hex) preserve the operands and destinations. Only the four-byte compiler relocation fields are masked. Both Once callbacks, the argument cell and the error and padding vtables are checked separately. The Rayon registry constructor remains 4,278 versus 4,282 bytes with register and instruction-order differences. Its thread-count helper is 1,051 versus 778. Neither is credited. No whole-pool or Foundation identity claim follows.

## Replay

Rust 1.95.0, optimized PIC rlib, 16 codegen units, overflow checks and ThinLTO. The linked comparison uses the previously locked jemalloc dependency. Run from repository root with cached crates.

```sh
p=research/work-items/RE-001-node115-foundation-pool
for rep in a b; do
    w=work/foundation-pool-$rep
    CARGO_TARGET_DIR="$PWD/$w/allocator" cargo +1.95.0 build --release --locked --offline -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/pool" "$w/allocator/release/deps"
    python3 -B "$p/verify.py" "$w/pool"
done
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml worker_pool
```

[Offline validation](validation.txt) includes failure, reversed and equal bounds, zero, odd counts, the upper transition and a real local pool. Nine altered sites, eight opcode changes and 45 operand redirects are rejected on each rebuild.
