# RE-001 | Owned captures across lock diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local work.
Static target checks and offline synthetic Rust tests only.

## What happens if diagnostics unwind before the operation?

At `0x29b1360` the capture pointer is saved in RBX. With the detection
flag zero, the operation runs immediately. When enabled, the wrapper
pushes the lock, runs diagnostics and calls the same operation. The normal
path releases through `0x26e2610`. The cleanup at `0x29b1cdc` calls the
release, then tests BPL to distinguish an unconsumed capture. At
`0x29b1cf9` a nonzero capacity at +0 causes a sized free of the pointer at
+8 before resuming the exception. A zero capacity skips that free. The
[String probe](../RE-001-node115-foundation-lock-scopes/driver.rs)
reproduces this byte-buffer layout. Its precise application type is unknown.

[Sixteen scopes](records.json) have one direct incoming call each. All
clear the worker exemption. Call arguments point to three source locations.

| Site | Wrappers | Cleanup before unwinding |
| --- | ---: | --- |
| info_server/src/abci_state_info_handler.rs 82:16 | 12 | Inline capacity check, sized free via `0x64df4a0` |
| evm_rpc/src/evm_rpc.rs 466:34 | 2 | `0x29c1ee0` calls `0x29eba30`, `0x29c87b0` calls `0x29ebee0` |
| node/src/consensus/execution_state.rs 139:30 | 2 | `0x29c5860` calls `0x29ee000`, `0x4f1cfb0` calls `0x4f33ea0` |

The four out-of-line cleanups receive the original capture pointer and
resume via `0x63f0a50`. Each has a distinct target FDE. The [driver](build.sh)
uses a potentially panicking destructor to model this call boundary.
Neither its synthetic size nor its contents identify the target types.
The four destructors and all operation bodies remain uncredited.

## Branch and comparison controls

The [prior probe](../RE-001-node115-foundation-lock-scopes/README.md)
produced CMP 1 and JNE where the target has CMP 0 and JE. This packet
keeps those negatives and rechecks offsets 31 and 32. Forcing inlining
of the unit implementation of `TrackingDetails::capture` removes the
intermediate call from the disabled path before ThinLTO. A separate
experiment with a constant empty result also matched. These experiments
do not establish the original source spelling. The [source check](verify.py)
permits only the inlining annotation and, for the last scope, the two
[previously tested slice snapshots](../RE-001-node115-foundation-lock-snapshot/README.md).

Both [offline builds](validation.txt) agree on the [object bytes](rebuilt.hex).
Of 39,686 bytes, 34,556 agree raw and all 34,390 outside relocation fields
and checked TLS relaxations agree. Each body has seven held-stack and one
worker TLS reference. The verifier binds both calls to the operation,
checks support edges and rejects mutations of the flag, cleanup, entry,
and paired transfers. All 1,228 operand redirects change the computed
destination. Each build rechecks both 509-byte collectors against the
separate 525-byte acquisition comparisons. Supporting bodies receive
no new credit.

[Drop tests](owned.rs) cover tracked and bypassed success, worker-query
panic and operation panic. The capture drops once. A failed worker query
releases the lock before dropping the capture. An operation panic drops
it while the lock is still held. All paths leave the stack empty.

This extends the [99 earlier matches](../RE-001-node115-foundation-lock-results/README.md)
to 115 of 140 large scopes. The remaining 25 and full Foundation identity
are open. New work is MIT. Dependencies retain their licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-lock-owned
for i in a b; do
    w=work/lock-owned-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    bash "$p/test.sh" "$w/out" "$w/rate/release/deps"
done
```
