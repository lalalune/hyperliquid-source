# RE-001 | Critical-message operation under the lazy mutex

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison and offline builds only.

## Boundary and result

The [worker scope](../RE-001-node115-foundation-lock-worker)
at `0x154bec0` is called at `0x150b81c`. Both normal routes reach
`0x1544990`. Its seventh reference points at the 72-byte lazy prefix.
The byte at +72 is acquired before the sentinel check at +80.
If absent, a call through the prefix initializes 408 bytes, copied
through the memcpy import. The [configuration packet](../RE-001-node115-crit-msg-state-configure)
identifies the state and initializer. This is another operation on
the same object.

The operation reads the third flag reference at capture offset 16.
A true value forces the next flag true, otherwise the next byte comes
from capture offset 24. The call at `0x1544a59` passes both flags,
message, site and timestamp to the [repeat handler](../RE-001-node115-critical-message-repeat-throttle).
Three vector transfers return 48 bytes before unlock. At `0x150b821`
the consumer distinguishes signed minimum and signed minimum plus
one in the first word. The [driver](driver.rs) uses nested Options to
model these two sentinels. The 48-byte payload and the state after
the first string are layout probes. Their original types are open.

The worker packet used an opaque operation. A direct result transfer
trial here produced 311 bytes. Returning a nested result from a public
function with two handler call sites produced 357, including an extra
return-register move. Letting rustc specialize a private operation
for its caller produced all 354 bytes. The [verifier](verify.py)
binds the eight displacement fields and checks 322 raw equal bytes
outside those fields. It checks both caller records separately.
The target names `base/src/crit_msg.rs:356:19` and the probe names
its own handler call. Their descriptors differ. The 166-byte local
handler also differs from the 4,485-byte target and is excluded.

All 40 bytes of the exception table at `0x1794a0` agree. Initializer
and handler exceptions both reach +314, which releases the lock
before resuming. The tests exercise both failures, reuse after unwind
and all four flag pairs. See [object bytes](rebuilt.hex),
[bindings and negative comparison](records.json) and [output](validation.txt).

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
optimization level 3 and checked overflow. The object bytes are unchanged. The
probe declares its own `CodeLocation` and imports Chrono directly instead of
linking the edition 2024 `node115-base` rlib.
Registered as one first-party Foundation window (354 bytes).
No gate change.

## Replay

Run from the repository root with the pinned offline cache. `$deps` is a release
dependency directory with Chrono 0.4.38.

```bash
stem=research/work-items/RE-001-node115-foundation
for i in a b; do
    w=work/critical-operation-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline \
            --manifest-path "$stem-${pair#*:}/Cargo.toml"
    done
    bash "$stem-critical-operation/build.sh" "$w/out" "$w/rate/release/deps" "$deps"
    python3 -B "$stem-critical-operation/verify.py" "$w/out"
done
```

No captured execution, handler equivalence or component closure is claimed.
