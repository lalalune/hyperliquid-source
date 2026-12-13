# RE-001 | When does a tracked lock report a Rayon worker?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated
Foundation changes. Static target analysis and offline Rust builds only.

## Evidence

Among the [release callers](../RE-001-node115-foundation-lock-release/README.md)
145 contain a load of -0x488 followed by a zero test through FS and a
reference to `unexpected rayon thread index`. Five other callers are the
already identified LocalKey acquisition helpers. The [verifier](verify.py)
records the check and message addresses per enclosing FDE. The target TLS
segment is 0x1180 bytes and its final 0x660 bytes are zero-initialized.
The matching instruction in the rebuild refers to the eight-byte
rayon-core WORKER_THREAD_STATE object in .tbss. The inferred condition is
equivalent to testing whether current_thread_index returns Some.

At 0x154bec0 the disabled path skips the entire check. The tracked path
gets a guard from 0x15d3a10 before testing the flag at 0x154bf1d. A set
flag skips even the TLS read. On an unexpected worker the code clones
the held stack through 0x15d3300, then passes the caller's file and line
and monotonic time to 0x1563d10. This differs from the fixed recursive
report site. The stack copy is freed before the operation. Both routes
invoke the same operation at 0x1544990. Normal return and unwinding release
the tracked guard through 0x156f3b0.

The caller at 0x150b81c passes seven pointers, result storage and a true
flag. The final pointer names the owner accessed at payload offset 48.
The result copy at 0x1544a62 covers 48 bytes. The other three lazy mutex
calls also set the bypass flag. All four use the location at 0x63f8db0,
base/src/lazy_mutex.rs line 46 column 17. They establish the bypass path.
The warning arm is present in the generic code.

## Implementation and limits

[LockId::worker_scope](../../../src/node115-base/src/lock_id.rs) takes a
lazy worker predicate so the base crate has no scheduler dependency.
The [driver](driver.rs) supplies rayon-core 1.12.1. Its operation is an
ABI probe with a possible unwind. The actual application operation remains
open. The inspection callback alone keeps the violation vector. An earlier
capture closure changed two branch bytes at offsets 31 and 33. Selecting
the retained details by return type reproduces the branch and preserves
the prior acquisition and release machine code. Source coordinates and
compiler names were refreshed in the four earlier lock packets.

Two builds give the same [507-byte wrapper](rebuilt.hex) and
[comparison records](records.json), including 421 raw equal bytes.
Only four-byte relocation operands and the checked GOTTPOFF
initial-exec to local-exec rewrite are normalized. All 22 destinations
are checked. Twelve supporting bodies match separately without claiming
their entire call graphs. The allocator target is bound by its GOT slot.
The seven-pointer payload is unequal and the pair-return probe is 518 bytes
against 501 at 0x154c0c0. The other 144 worker checks receive no credit.
This establishes neither complete application behavior nor component identity.

[Tests](../../../src/node115-base/tests/lock_tracking.rs) cover bypass,
caller sampling, payload execution, and both predicate and payload panics.
The [smoke test](smoke.rs) runs the reconstructed scope in a local
one-worker Rayon pool. See the [offline logs](validation.txt).
The comparison crate reuses the occurrence table adapters from the
[acquisition packet](../RE-001-node115-foundation-lock-acquire/README.md).
New code is MIT. Dependencies retain their upstream licenses.

## Replay

Use the pinned offline cache and fresh directories. No captured code runs.

```sh
p=research/work-items/RE-001-node115-foundation-lock-worker
for rep in a b; do
    w=work/lock-worker-$rep
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    bash "$p/smoke.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
done
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml
```
