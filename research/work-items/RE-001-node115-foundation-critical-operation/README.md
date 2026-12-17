# RE-001 | Critical-message operation under the lazy mutex

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local work.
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

## Replay

Prepare the two dependency trees as in the
[critical counts packet](../RE-001-node115-foundation-critical-counts).
From the repository root run

```bash
p=research/work-items/RE-001-node115-foundation-critical-operation
for i in a b; do
    w="$PWD/work/critical-$i"
    bash "$p/build.sh" "$w/operation" "$w/rate/release/deps" "$w/maps/release/deps"
    python3 -B "$p/verify.py" "$w/operation"
done
```

No captured execution, handler equivalence or component closure is claimed.
