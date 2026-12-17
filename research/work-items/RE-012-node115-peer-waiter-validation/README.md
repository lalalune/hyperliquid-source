# RE-012: does #115 replace a peer waiter the way the waiter-handoff packet says?

- Component ID: transport (issue #3911), task RE-012. Validation of commit
  `28b04c026` (`research/work-items/RE-012-node115-channels/waiter-handoff`
  and the test `replacing_cancelled_waiter_receives_frame_sent_by_old_waker_drop`
  in `src/net-utils/src/channel/tests.rs`).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `98067e4252f721dc6abcc230f19db6389f0742fb` (origin/main).
- Claim status: observation for the Capstone facts, the censuses and the
  interpreted rows; the vtable-entry roles and the tokio identity are
  inference; open items are listed at the end.
- Scope included: every address the subject cites, the whole register
  function `0x5ce91b0`, the one-word send `0x2cee110` (with `0x2ccf910`'s
  tail-block path), the receive body of `0x2ced6b0` from `0x2ced799` with
  `0x2ccf230` and `0x5ce91b0` executed, the 16-byte sender's bitmap store.
  Excluded: the coop-budget prologue and the `fs:` paths of `0x2ced6b0`
  (`0x2ced6be..0x2ced794`, `0x2ced833..0x2ced86d`), block allocation and
  reclamation, the channel close path, the unwind landing pads of
  `0x5ce91b0` (`0x5ce9286..`), and which channel instance the `0x2e07761`
  sender and the selector receivers share.

## Answer

Every binary claim of the subject holds on #115. The interpretation also
covers the two paths the subject only inspected (the failed release and a
send during the clone) and pins one precision: the slot "clear" stores 0 to
the vtable word only.

| Subject claim | Verdict | Evidence |
| --- | --- | --- |
| Both peer selectors (`0x2ad01f5`, `0x2ad421d`) reach `0x2ced6b0` through `0x2ce0de0` | holds | facts; the only rel32 references to `0x2ce0de0` are those two and to `0x2ced6b0` are `0x2ce0ead`/`0x2ce0ecd` (both inside `0x2ce0de0`, a two-branch select poll whose other branch is `0x2cf08b0`); no `lea` or RELATIVE reference to either |
| An empty first pop passes channel+0x100 via slot `0x64e0518` to `0x5ce91b0` | holds | `0x2ced7b9 lea rdi, [r15 + 0x100]`, `0x2ced7c3 call [0x64e0518]`; RELATIVE `0x64e0518` → `0x5ce91b0` is the only slot naming it and it has no rel32 caller (23 slot users in `.text`); every empty-first-pop row calls it |
| The replacement pair is installed at `0x5ce91ed`/`0x5ce91f0`, and the release CAS 1 → 0 at `0x5ce91fb` precedes the old pair's +0x18 call at `0x5ce920b` | holds | row `register/waiting_replace_old`: `old.drop` runs with the waker word `[clone,clone,0]` |
| A failed release reaches `0x5ce9220` and calls both +8 callbacks, old first | holds | rows `register/waiting_replace_old_wake_during_clone` and `receive/send_in_new_clone`: `old.wake` then `clone.wake`, both after the vtable word is cleared (`0x5ce9235`) and the state stored 0 (`xchg`, `0x5ce923e`) |
| The one-word sender (`0x2e07761` → `0x2cee110`) stores at stride 8 and sets block+0x110 at `0x2cee18c`, which `0x2ccf37f..0x2ccf392` reads | holds | send rows (slot 0 / ready 0x1, slot 5 / ready 0x20); in `receive/send_in_old_drop` the real `0x2ccf230` takes the frame the nested send wrote |
| The 16-byte sender `0x2ced920` uses another bitmap | holds | `0x2ced9a0 lock or qword ptr [rax + 0x210], r15` and block lookup `0x2ccfe50`, not `0x2ccf910` |
| The sender sets bit 1 of channel+0x110; when it was 0 it takes the pair, clears the slot, releases and calls +8 at `0x2cee1e3` | holds, with a precision | row `send/open_waiting_waker`: `clone.wake` runs with `[-,clone,0]`. Only the vtable word is zeroed (`0x2cee1ca`); the data word stays. State 1, 2, 3 → 3, 2, 3 with no call |
| The closed path shares the payload destructor slot `0x64e4cb8` | holds | rows `send/closed_*`: the slot (RELATIVE `0x5a8e7c0`) runs only when the strong count reaches 0; `al` 0 and the meter rolled back. It has 168 slot users, three in each selector FDE (`0x2ad03f0`, `0x2ad0514`, `0x2ad0cb8`; `0x2ad4418`, `0x2ad4527`, `0x2ad4cbf`) |
| A send from the displaced waker's destructor wakes only the replacement; the repoll at `0x2ced7d3` takes the frame and `0x2ced7fe` decrements the meter | holds | row `receive/send_in_old_drop`: `new.clone`, `old.drop`, `send{ clone.wake }`, then `Ready(Some(payload))`, meter 0, permits 0, index 1, waker word `[-,clone,0]`. These are the subject test's assertions (old 0 wakes, new 1, ready, pending 0) |
| +0x18 is drop and +8 a consuming wake | inference, consistent | +0x10 is only called on the borrowed `&Waker` (`0x5ce9219`, WAKING arm), +0x18 on the pair just overwritten, +8 on pairs taken out of the slot, and no taken pair later reaches +0x18 |

The subject's own probe controls compared its byte table with patched copies
of itself, so they could not show a behavioural change. Here every control
re-derives the rows from patched target bytes.

Rows the subject did not cover: with `rx_closed` set and no held permit the
receive still registers (clone, old drop) before `Ready(None)`
(`rx_closed_idle`); a held permit (permits 2) keeps it `Pending`
(`rx_closed_permit_held`); bit 33 of the block's ready word gives
`Ready(None)` from the first pop without registering (`tx_closed_empty`); a
send at the permit limit `0xfffffffffffffffe` reaches the abort slot
`0x64e02e8` after its meter increment (`permits_at_limit`).

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, rustc and
cargo 1.95.0. Run from the repository root with the pinned artifact
hydrated. The binary is only read.

```sh
p=research/work-items/RE-012-node115-peer-waiter-validation
python3 $p/verify.py      # re-derives facts.tsv, vectors.tsv, controls.tsv (~8 s)
(cd src/net-utils && cargo test --locked --offline --features channels --lib -- channel::tests --test-threads=1)
(cd src/net-utils && cargo test --locked --offline --features channels --test channel_waiter_interleaving)
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the tables. Interpretation details:

- `tools/x86_115.py` executes the target code. Waker vtable entries,
  the payload destructor slot and the abort slot are hooks; the `clone` hook
  returns a distinct `clone` pair so later calls show which pair they use.
  The `0x2cee168 lock xadd` is executed by the verifier (bytes
  `f0 49 0f c1 9e 88 00 00 00` only).
- Receive rows enter `0x2ced6b0` at `0x2ced799` with the registers the
  state-0 prologue leaves when there is no coop budget (`0x2ced744..0x2ced74a`:
  r13 = waker, r14 = 0, rbp = 0) and the prologue's frame (six saved
  registers, `[rsp+8]` = future+0x20). Each run must return to the sentinel
  with every callee-saved register restored.
- A callback marked `send` runs `0x2cee110` on the same memory with its own
  registers and a stack 0x1000 below the caller's, so the interleaving
  comes from target bytes only. `set_waking` ORs 2 into the state word, the
  store a concurrent `fetch_or(WAKING)` makes.
- The channel image is one block (start 0, head = free head = tail block),
  so `0x2ccf910` returns the tail block and `0x2ccf230` skips reclamation.

## Evidence

- `facts.tsv`, 114 rows: 11 exact FDE extents (with gap-free Capstone
  decodes), 85 exact instructions at the cited addresses, 2 slot
  relocations, rel32 censuses of `0x2ce0de0`, `0x2ced6b0`, `0x2cee110`,
  `0x2ccf230` (5 callers), `0x5ce91b0` and `0x5a8e7c0` (none), and slot
  users of `0x64e0518` and `0x64e4cb8`, split by the selector, receive and
  send FDEs.
- `vectors.tsv`, 25 rows: 7 register (state 0 empty or replacing, WAKING
  set during the clone with and without an old pair, states 2, 1, 3), 9
  send (waker states 0..3, no waker, position 5, closed with the last or a
  shared reference, permit limit) and 9 receive (send in the old drop, no
  send, send in the new clone with and without an old pair, first
  registration, value already queued, tx closed, rx closed idle and with a
  held permit).
- `controls.tsv`, 11 byte patches. Nine change 1..11 of the 25 rows:
  release `jne` → `je`, old pair +0x18 → +8, WAKING arm +0x10 → +8, skip the
  failed-release old wake, send wake +8 → +0x18, ready bits at +0x118, take
  when busy, repoll result ignored (`jne` → `jmp` at `0x2ced7dc`), meter
  `dec` → `inc`. Two are refused: a changed `xadd` byte, and the subject's
  nop'd repoll (`0x2ced7d3..0x2ced7d7`), after which `0x2ced7d8` tests the
  register's leftover `eax` (1) and the hook-poisoned `rdx`; in
  `no_send_replace_old` (permits 0) the `lock sub` at `0x2ced7e3` borrows and
  `0x2ced7ec` reaches the abort slot.
- `tests.log`: the six `channel::tests` (the subject's test included) and
  the new integration test pass.

## Implementation and comparison

`src/net-utils/tests/channel_waiter_interleaving.rs` (new) checks the
locked tokio 1.53.1 model of `net_utils::channel` against row
`receive/send_in_new_clone`: the new waker's hand-built `clone` sends a
frame; the poll returns the frame, the event order is `new.clone`,
`old.wake` (`old.drop` is that waker's own consuming wake releasing its last
reference), `clone.wake`, pending is 0 and closing wakes nobody. It is an
integration test because the library forbids `unsafe`. The interleaving
lives in tokio's `AtomicWaker`, so no Rust model mutant is run. No
compiled-code comparison or byte credit is claimed.

## Results and limitations

| Metric | Value |
| --- | --- |
| Subject binary claims holding | 10 / 10 (one as inference) |
| Exact facts / FDE extents / censuses | 85 / 11 / 16 rows |
| Interpreted rows (register / send / receive) | 7 / 9 / 9 |
| Byte controls changing rows or refused | 11 / 11 |
| Rust tests (channel unit / new integration) | 6 / 1 passing |

Open:

- Instance identity: nothing here shows that the `0x2e07761` sender and the
  receivers polled from `0x2ad01f5`/`0x2ad421d` share a channel.
- The coop-budget prologue, the budget-exhausted arm and the channel close
  path are not interpreted; the "no wake on close" assertion rests on the
  empty waker word after the take, not on interpreted close code.
- Hooks stand in for real wakers; whether a #115 waker's drop can send on
  this channel is not shown.

No progress gate is requested. Next question: which channel object does the
`0x2e07761` sender (FDE `0x2e075f0`) write, and is it the one whose receiver
the selectors poll?
