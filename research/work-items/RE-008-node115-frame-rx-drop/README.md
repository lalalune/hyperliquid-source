# RE-008 · #3926 · <Rx<Frame> as Drop>::drop (0x5aab4c0) and its guard drop (0x5a47d60)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Two whole #115 FDEs, 847 B, are equal outside their relocation fields and equal in full after
S + A - P with each field linked to the #115 destination of its role. Newly registered: no window
covered either extent on origin/main before this packet.

| #115 extent | Function | Bytes | Raw equal | Relocations |
|---|---|---:|---:|---:|
| 0x5aab4c0..0x5aab734 | `<tokio::sync::mpsc::chan::Rx<Frame, unbounded::Semaphore> as Drop>::drop` | 628 | 570 | 18 |
| 0x5a47d60..0x5a47e3b | drop of the `Guard` inside that `drop` (drains and releases the remaining values) | 219 | 193 | 8 |

Both come from the UNCHANGED sources of
[batch 17](../RE-008-node115-consensus-identity-batch-17/README.md), build `ends` (messages crate 2
codegen units, channels crate 2), rustc 1.95.0, tokio 1.53.1 from `src/net-utils/vendor`; batch 17 had not
compared these symbols. `Frame` is the batch-15 model `enum Frame { Plain(Bytes), Split(Arc<Body>, Arc<Vec<Row>>) }`:
the three payload `Arc::drop_slow` GOT slots it releases are the batch-15 BUFFER (0x64e4cb8 -> 0x5a8e7c0),
BODY (0x64e4f98 -> 0x5a8d7c0) and ROWS (0x64e4fa0 -> 0x5a8b3e0) slots. The other roles are
`list::Rx<Frame>::pop` 0x581a100, `notify_waiters`, parking_lot `lock_slow`, `std::process::abort`,
`_Unwind_Resume` and `panic_in_cleanup`; the guard drop is called from 0x5aab4c0 at +0x262.
The destinations are read from #115 (the role table in [verify.py](verify.py)); the bytes outside the
fields come from the compiler.

## Owner

Component consensus (the payload is the consensus `Frame` of batch 15), dependency vendored-crates:
the code is tokio 1.53.1 `Rx::drop`, so it is not first-party credit. The only direct caller of
0x5aab4c0 is 0x5a3a150, registered as a differing-callee copy of 0x2a9e8c0 (receiver drop); `verify.py`
checks both caller edges. Another copy of `Rx<Frame>::drop`, 0x2cd9a10, is registered as
foundation/vendored-crates from another packet; these two are separate FDEs.

## Evidence

- [verify.py](verify.py): builds twice, picks the one symbol of each name whose bytes match, links its fields,
  flips every target byte as a corruption control, and checks [records.json](records.json) and
  [rebuilt.hex](rebuilt.hex) (the unlinked rebuilt bodies).
- [offline.log](offline.log): toolchain and the output of `python3 -B verify.py`.

No execution of #115, no networking. Unknown: the real Rust names of `Frame`, `Body` and `Row`.
