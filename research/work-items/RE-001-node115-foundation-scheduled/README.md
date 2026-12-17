# RE-001 | Named launches and scheduled observers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
Only static analysis and offline Rust builds were used.

## Launch sequence

The [earlier vtable analysis](../RE-001-node115-lu-vtable-consumers/README.md)
left the task interface open. The [Rust implementation](../../../src/node115-base/src/scheduled.rs)
reproduces a pinned boxed Future passed by value. All seven launch forms
check one Once at `0x64f03d8`, initially 3. The slow path points to
base/src/lu.rs line 215 column 36. The two method slots in `0x6401200`
select a shim at `0x15d8690` and callback at `0x15d2fb0`. The callback
creates `tokio_scheduled_observer_fast` with 1.0 and then
`tokio_scheduled_observer_slow` with 30.0. Both go directly to
`0x15d6730` with the flag set, bypassing the Once. Each observer has
size 168, alignment 8, release at `0x15d9ca0` and poll at `0x15d6e00`.

| Target | Behavior | Bytes |
| --- | --- | ---: |
| 0x15d6230 | Box a 160-byte future | 224 |
| 0x2a90f00 | Box a 176-byte future | 224 |
| 0x2a90fe0 | Box a 2,464-byte future | 224 |
| 0x2a910c0 | Box a 6,864-byte future | 224 |
| 0x2a911a0 | Box a 640-byte future | 224 |
| 0x15d6310 | Forward the name, boxed task and flag at offset 32 | 169 |
| 0x15d6ef0 | Dispatch by optional name, dropping the unnamed task handle | 212 |
| 0x15d6e00 | Poll the repeating observer and rearm after completion | 225 |

The [driver](driver.rs) supplies five aligned payload layouts with
an opaque release callback. These establish wrapper allocation, move,
handoff and cleanup behavior only. A non-unwinding destructor gave
218 bytes in each boxing wrapper. The [verifier](verify.py) follows the
rebuilt release thunk to the destructor used on allocation failure,
checks all 14 table entries and binds twelve caller sites. The two
[forwarder builders](../RE-008-lu-unfold-channel-115/README.md) call the
optional-name route through `0x64e1758`. A null data pointer skips
observer setup. A present empty string still takes the named route.

## Wait lifetime and limitations

The observer polls the wait stored at offset 8. A pending wait sets state
3. After completion its cleanup precedes rearming with the original
seconds. The [duration analysis](../RE-001-node115-lu-f64-scaling/README.md)
and replay identify Duration::from_secs_f64 and Tokio Sleep. Both signed
zeros bypass construction. A positive subnanosecond value still constructs
a timer even when the converted duration rounds to zero. A debug assertion
preserves the seconds value across the await in this reconstruction.
The original reason for the extra saved word remains unknown.

The [records](records.json) retain the full target and source gaps.
The wait poll differs in unwind paths at 953 versus 955 bytes. The
optional timer release is 210 versus 136 bytes and the direct spawn
548 versus 586. The worker handoff uses a 135-byte ABI probe for a
1,733-byte target. The payload methods, transitive runtime behavior,
tracking semantics of the launch flag and component identity remain open.

Two builds reproduce [16 complete bodies](rebuilt.hex) with 166
four-byte fields. The eight Foundation windows have 1,309 raw equal
bytes of 1,726. The other eight, including the standard library Once
callback, have 963 raw equal bytes of 1,166. Every unmasked byte matches.
[Offline validation](validation.txt) includes controlled corruption and
tests with supplied timers and handoff callbacks. No captured executable
runs. New code is MIT. Dependencies retain their original licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-scheduled
for rep in a b; do
    w=work/scheduled-$rep
    CARGO_TARGET_DIR="$PWD/$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
        cargo +1.95.0 build --manifest-path "${p%-scheduled}-blocking/Cargo.toml" --offline --locked --release -j2
    CARGO_TARGET_DIR="$PWD/$w/alloc" cargo +1.95.0 build \
        --manifest-path "${p%-scheduled}-registration/Cargo.toml" --offline --locked --release -j2
    bash "$p/build.sh" "$w/out" "$w/alloc/release/deps" "$w/tokio/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline -j2
```
