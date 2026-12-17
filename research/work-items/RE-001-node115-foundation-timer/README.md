# RE-001 | Split timer polling and cancellation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with Foundation changes.

## The outer poll

At `0x2d4f790` the four signed offsets at `0x6105f4` resolve to entry,
completed, poisoned and pending paths at +33, +190, +177 and +71.
The initial poll stores the seconds again at +8. Both signed zeros
complete without constructing the inner future. Unordered input
continues to the duration conversion. A suspended inner poll at +16
resumes through the method at `0x2d4f8b0`. Both panic branches have
the location base/src/lu.rs 63:46.

Four direct callers include the [two channel forwarders](../RE-008-lu-unfold-channel-115/README.md).
The [listener poll](../RE-012-node115-listen-bind/README.md) at
`0x5a2f550` has the same four state offsets with a different jump table.
The [probe](driver.rs) takes both poll addresses from the existing
[scheduled module](../../../src/node115-base/src/scheduled.rs).
The new 273-byte Foundation window has 219 raw equal bytes.
All 213 bytes outside its 15 fields match.

## Why timer cleanup changed size

The [first build](../RE-001-node115-foundation-scheduled/README.md)
produced a 210-byte optional timer release. ThinLTO imported the entry
cleanup into this function. With the LLVM import instruction limit set
to zero, the rebuilt 136-byte routine at `0x15df190` checks the empty
tag 2 and calls the TimerEntry destructor through `0x64dfe40`.
The subsequent scheduler release selects one of two Arc slow paths and
the optional waker calls its drop slot. The unwind path calls the
43-byte scheduler handle release at `0x15deac0`. All 35 timer bodies
bind the same two slow paths and 35 distinct handle releases. Fourteen
other 43-byte candidates lack this edge and remain uncredited.

The [verifier](verify.py) compares every same-size FDE, checks both
ordinary and unwind timer references and resolves each nested release.
Of 105 verified windows, 15 were previously matched. Five had prior
extent mismatches in the listener and report timer packets. Their
original evidence and catalogue entries remain intact. These five
successful new comparisons are recorded under rechecked with no new
credit. The new dependency windows cover 30 optional timers, 33 handles,
17 Sleep destructors and four inner wait destructors. The two inner
polls still have 772 bytes against 784. The separate TimerEntry callee
at `0x5ceafd0` has 468 bytes against 53 in this configuration. Only its
call binding is established. Transitive dependencies and Foundation
identity remain open.

[Records](records.json), [compiler bytes](rebuilt.hex) and [offline logs](validation.txt)
preserve both replays and the controls. Of 7,860 new bytes 6,440 match
raw and all 6,312 unmasked bytes agree. No captured executable ran.
New code is MIT. Third-party packages retain their licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-timer
for rep in a b; do
    w=work/foundation-timer-$rep
    CARGO_TARGET_DIR="$PWD/$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
        cargo +1.95.0 build --manifest-path "${p%-timer}-blocking/Cargo.toml" --offline --locked --release -j2
    CARGO_TARGET_DIR="$PWD/$w/alloc" cargo +1.95.0 build \
        --manifest-path "${p%-timer}-registration/Cargo.toml" --offline --locked --release -j2
    bash "$p/build.sh" "$w/out" "$w/alloc/release/deps" "$w/tokio/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
```
