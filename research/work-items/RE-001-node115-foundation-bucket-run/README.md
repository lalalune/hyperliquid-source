# RE-001 · Timed bucket dispatch and observer lookup

Linux x86-64 node #115. SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline inspection and locally rebuilt Rust only. This follows the [bucket names](../RE-008-bucket-guard-names-115/README.md) and [parameter stores](../RE-008-bucket-guard-constants-115/README.md) through the complete timed wrappers.

## Decision and work

[BucketGuard::decide](../../../src/node115-base/src/bucket_guard.rs) uses the existing millisecond guard. In the positive-divisor path at `0x2d1d7b7`, the unsigned quotient replaces the previous bucket only when strictly larger. The caller stores that decision at byte 32 after a name slice and two binary64 values, then calls `0x2c7e0b0`. The same comparison appears at `0x4770e5e` and `0x595edbf`. The decision to advance precedes both the work and the clock reads. The target's zero-divisor policy is outside this result.

[BucketDecision::run](../../../src/node115-base/src/bucket_guard/timed.rs) consumes this record. All eight functions return the flag. A false flag bypasses both clock reads, work, lock and observer. A true flag brackets the work with two CLOCK_MONOTONIC reads through `0x5c842e0`. The elapsed seconds use the nonnegative difference from `0x5c84210`, defaulting to zero on a reversed interval. The code computes seconds plus nanoseconds divided by 1e9, with a zero fallback on the infinity comparison. The Rust finite check is applied to the elapsed duration only.

| Caller | Timed FDE | Work inside the interval |
| --- | --- | --- |
| 0x2d1d80c | 0x2c7e0b0 | Four arguments to 0x2d1d880 |
| 0x518568c | 0x5617780 | Four arguments to 0x5185700 |
| 0x518540c | 0x5617ba0 | Four arguments to 0x51866a0 |
| 0x2be5ce0 | 0x422dbb0 | Three arguments to 0x3cea030 |
| 0x5a5de24 | 0x5617370 | One pointer to 0x59db990 |
| 0x595ee07 | 0x5617fc0 | One pointer to 0x59db700 |
| 0x4770e9e | 0x4780430 | Clear the word at +24 through a captured pointer |
| 0x4230891 | 0x422cff0 | For a present input store its checked product if it fits, otherwise leave output unchanged. With absent input store the supplied default. Clear the option in every case. |

## Observation

The global cell at `0x64efc58` is acquired **after** timing. The comparison uses parking_lot, a LazyLock and a BTreeMap keyed by an owned copy of the original name. The 23-byte initializer, four pairs of 75-byte Once handlers and the corresponding vtables match. The lock is released on normal return and on unwinding from recording. Only a vacant entry formats `bucket_guard/{name}` and calls `0x1548bb0` with zero mode and the first parameter. It sets the optional secondary value at +0/+8 and replaces the initial 1000 at +0x238 with 10. This happens once per name. Each completed interval calls `0x1547530` with count one and the measured seconds at `base/src/bucket_guard.rs:118:21`.

The [probe](probe.rs) retains five callback shapes. Three have opaque external work, with no reconstruction credit for those callees. The [observer layout](guardenv.rs) reproduces the 608-byte stride, string, a deque, a contiguous sample vector, two optional daily streams, configuration and release offsets. The remaining words represent unknown state. The constructor and record functions in this fixture expose only their call conventions. The production trait leaves both operations to the caller. The tests supply an independent observer, including a panic before acquisition and name reuse across guards.

## Validation and limits

[Records](records.json) give the linked destinations and the exact source offsets in [rebuilt.hex](rebuilt.hex). Only four-byte compiler relocation fields are masked. The matcher checks the GOT, import names, vtables, assertion sites, labels and formatting strings separately. The four entry functions comprise three 411-byte lookups plus the 753-byte version with insertion inlined. All four 4,373-byte node splits also match. The 753-byte result uses a separate build retaining just the reset callback with LLVM inline threshold 350. The standard build supplies the other comparisons. Compiler-local LLVM suffixes are ignored for symbol identity, and same-body merged closures must agree in all bytes and operands.

Eight first-party FDEs add 8,392 bytes. Twenty-two new dependency FDEs add 22,055 bytes. Fourteen dependency bodies are rechecked. The 188-byte cleanups at `0x4c331e0` and `0x51c4410` remain 144 bytes in the replay. Daily stream releases below the other cleanup routines, clock error handlers, observer creation and recording, and external work remain separate questions. No full observer implementation, linked-image identity or completion gate is claimed.

## Replay

From the repository root with Rust 1.95.0 and cached dependencies, use empty output directories. The allocator and parking_lot come from the locked occurrences replay. The map replay builds the integrated Foundation library. [Offline results](validation.txt) include the [tests](../../../src/node115-base/tests/bucket_run.rs) and both builds, each rejecting 38 context changes, 44 opcode mutations and 779 operand redirects.

```sh
p=research/work-items/RE-001-node115-foundation-bucket-run
for rep in a b; do
    w=work/foundation-bucket-run-$rep
    CARGO_TARGET_DIR="$PWD/$w/locks" cargo +1.95.0 build --release --offline --locked -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    CARGO_TARGET_DIR="$PWD/$w/base" cargo +1.95.0 build --release --offline --locked -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-map-helpers/Cargo.toml --bin map-probe
    bash "$p/build.sh" "$w/replay" "$w/locks/release/deps" "$w/base/release/deps"
    python3 -B "$p/verify.py" "$w/replay"
done
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml --test bucket_run
```
