# RE-015 | Drop glue of the thread monitor future (0x15e0270)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline Rust builds only. Issue 3909.

## Result

`0x15e0270` (570 bytes, one complete FDE) is
`core::ptr::drop_in_place` of the future returned by `monitor` in
[supervision.rs](../../../src/node115-base/src/supervision.rs): the
`thread_spawn_forever` monitor that polls `JoinHandle::is_finished`, waits one
second between checks and reports through a Tokio one-shot `Sender<String>`.
The rebuilt function is relocation-qualified: all 482 bytes outside the 22
relocation fields equal #115. The 88 relocation bytes differ, so the
function is not raw-equal. All 22 relocation destinations were decoded from
#115 and checked against the callee each source relocation names
([records.json](records.json), [offline.log](offline.log)).

Observed in #115: the only callers are the two Tokio `raw::dealloc` bodies at
`0x15e51d0` and `0x15e5750` (future size 0xc0) and the `Stage` drop at
`0x15da3c0`. The state byte is at +0xba. State 0 drops the `JoinHandle`
(+0xa0: `pthread_detach`, then the thread and packet `Arc`s) and the
`Sender` (+0). State 3 also drops the pending `Sleep` (+0x30) inside the
wait at +0x98/+0x90.

## Build

The source and harness are those of
[RE-001-node115-foundation-supervision](../RE-001-node115-foundation-supervision/README.md).
[build.sh](build.sh) runs that packet's two rustc commands (rustc 1.95.0,
edition 2021, opt-level 3, overflow checks, ThinLTO, prefixed jemalloc)
with `-C codegen-units=4` instead of 16 for the `sched` crate.

Why the unit count matters (observed in the
[log](offline.log)): the body and the cleanup code are the same in every
build. Only the landing pads differ. With 16 units the drop lands in a unit
where `Arc<std::thread::Inner, System>::drop_slow` is declared without
`nounwind`. LLVM then keeps an extra pad that releases the packet `Arc`
(658 bytes, three copies, none 570). In the unit holding `spawn_thread`,
ThinLTO import gives that declaration std's `nounwind` attribute. #115
behaves that way: its `JoinHandle` drop at `0x15df8a0` has no pad. With 4
units the copy in cgu.3 has the #115 pad layout and size. The sweep in the
log found 570-byte copies only at 2 and 4 units. At 2 units the copy also
matched on normalized instructions. 1 unit gives 542 bytes with a different
register assignment.

Inference, not proven: the `base` crate places this drop glue in a unit
that also imports std's thread code. The 4-unit build is a placement
stand-in. It is not the node's real unit layout. The packet's other
functions are still compared from its own 16-unit build, and this build is
used only for `0x15e0270`.

## Replay

`deps` holds tikv-jemallocator 0.6.0 built with `lto = "thin"` (without
bitcode, the ThinLTO link fails with "Can't find section .llvmbc"). `tokio`
is the supervision packet's Cargo build. Run from the repository root:

```sh
bash research/work-items/RE-015-node115-supervision-monitor-drop/build.sh work/c4 "$deps" "$tokio/release/deps"
python3 research/work-items/RE-015-node115-supervision-monitor-drop/verify.py build work/c4
python3 research/work-items/RE-015-node115-supervision-monitor-drop/verify.py
```

The last command rereads the committed [rebuilt.bin](rebuilt.bin) and #115
only. The test runs it.

## Registration

One window, `node115-foundation-supervision-monitor-drop-15e0270`, component
foundation with dependency rust-core. That follows the supervision packet's
other drop-glue windows (`0x15e0740`, `0x15dfc00`, `0x15df8a0`). No gate change.

## Open

The oneshot `Arc` slow release `0x15c2d00` is 188 bytes here and 176 in #115.
That is the supervision packet's known near miss. The monitor poll
`0x15ec360` (890) and the watcher poll `0x15ebfa0` (946) remain unmatched.
New code is MIT.
