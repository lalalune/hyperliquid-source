# 0x5a35480 forwarder: codegen-unit placement (partial)

Follow-up to the [forwarding study](../README.md), 2026-12-23. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This narrows the
gap; it does not match 0x5a35480 and changes no window.

## Observations (static, see [offline.log](offline.log))

- 0x5a35480 is the `call_once` entry of a boxed 152-byte closure. Its vtable 0x64b8df8 has one rip-relative
  `lea` in the loadable segments, at 0x5a79276 inside the consensus `in_msg forwarder` launcher 0x5a79040
  ([RE-008 packet](../../RE-008-i3926-in-msg-launch-5a79040/README.md)). The body holds the inlined
  `net_utils` channel code (Location `net_utils/src/channel.rs` 117:30 and 97:47) and tokio's
  blocking receive.
- Direct calls of 0x5a35480 (`inspect_probe.py --native`): `Rx::pop` 0x5818e00 twice, `Tx::push`
  0x581b0c0 and 0x581b6b0 once each, plus park, waker and drop helpers. So in #115 the two sends and
  the whole receive chain (`block_on`, `CachedParkThread::block_on`, `chan::Rx::recv`) are inlined,
  while the list operations are out of line.

## Probe

[main.rs](main.rs) compiles the closure from the historical channel module shared with
[blocking-recv](../../RE-012-i3911-b-blocking-recv/README.md) (inlinable `send`), boxes it as
`Box<dyn FnOnce() + Send>`, borrows the captures in the body, and adds tokio-level users of
`send`/`try_recv` for the same item types. [sweep.sh](sweep.sh) links it at several codegen-unit
counts and [inspect_probe.py](inspect_probe.py) lists the closure body's callees and compares the
probe's list instances with the #115 callees. Run from the repository root:
`bash research/work-items/RE-012-i3911-b-forward/cgu-placement/sweep.sh`.

| codegen units | closure body | out of line in the closure path | list push/pop instances |
| --- | --- | --- | --- |
| 1 | 3,396 B | tokio `UnboundedSender::send` (pop inlined twice) | none of #115 size |
| 2 | 693 B | `block_on`, `chan::Tx::send` | none of #115 size |
| 3, 4 | 686 B, 888 B | `block_on`; push called directly | 488 / 517 / 510 B |
| 5 | 1,111 B | `CachedParkThread::block_on`; push called directly | 488 / 517 / 510 B |
| 8, 16 | 670 B, 324 B | receive and sends outside the shim | 488 / 517 / 510 B |

With three or more units the probe's `Tx::push` and `Rx::pop` instances have exactly the #115 sizes
of 0x581b0c0 (488 B, 467 raw-equal), 0x581b6b0 (517 B, 496 raw-equal) and 0x5818e00 (510 B, 501
raw-equal). Those three windows are already registered by other packets; no credit is claimed here.
Whether the remaining 21, 21 and 9 bytes are only relocation fields was not checked.

## Inference and open question

The item layouts of the probe (64-byte message, 16-byte delivery) agree with #115, and the consensus
crate that holds the closure is built with more than one codegen unit. No tested count gives the #115
partition: list operations in another unit, but `block_on`, `CachedParkThread::block_on` and
`chan::Rx::recv` in the closure's unit. That placement depends on the consensus crate's other modules,
which are not reconstructed. Untried: moving the closure into a module sized like the consensus
`in_msg` module, or a CGU merge simulation (`RE-012-node115-tcp-write-polls/cgusim.py`).

## Inline-threshold and import-limit sweep (2026-12-24, negative)

[inline-sweep.log](inline-sweep.log) relinks the same probe with `-Cllvm-args=-inline-threshold` on the probe crate
(150, 225, 275, 350, 500) at 1, 3 and 4 codegen units, and at 3 and 4 units with threshold 275 and
`-import-instr-limit` 150, 250, 400 and 800. None gives the #115 shape (2,760 B; receive chain inlined, list
push and pop called):

- 1 unit: the receive chain (`block_on`, `CachedParkThread::block_on`, `chan::Rx::recv`) is always inlined, as in #115, but
  the list operations are too. Up to 225 the two sends stay out of line (3,418 and 3,396 B); at 275 they
  are inlined with `Tx::find_block` called (3,922 B); 350 and 500 are in the log.
- 3 and 4 units: `block_on` stays out of line at every threshold and every import limit; the import limit
  changes nothing (686 B at 3 units, 888 B at 4 units with threshold 275).

So the per-crate inline threshold that closed the metered sends
([RE-006-i3911-transport-dec24-metered-sends](../../RE-006-i3911-transport-dec24-metered-sends/README.md)) does not explain
this placement. The CGU-partition question above stays open.

## Diagnostic: the #115 call partition at one unit (2026-12-24, partial)

[outline.sh](outline.sh) relinks the probe at one codegen unit with tokio's `list::Tx::push` and `list::Rx::pop` marked
`inline(never)` in a scratch copy of the vendored tokio (the vendored tree is not changed). Output in
[outline.log](outline.log); [cmp_native.py](cmp_native.py) diffs normalized instructions (immediates and targets masked).

- The closure body is 2,754 B against 2,760 B. It calls `Rx::pop` twice and `Tx::push`, and inlines
  `block_on`, `CachedParkThread::block_on` and `chan::Rx::recv`: the #115 call partition.
- Only 209 of 566 #115 instructions line up with the probe's 555. Register assignment differs throughout
  (r13 against rbp for the TLS base, r12/r15 swapped), and the probe copies three capture words from rdi at entry
  where #115 keeps rdi.
- The probe's list instances are 123/96 B (push) and 422/465 B (pop), not #115's 488/517/510 B, because the attribute
  also stops `find_block` from being inlined into push. So the attribute is a stand-in for the partition,
  not the node's source.

Inference: with the #115 call partition the closure body is within 6 bytes of #115. What is left is register allocation
and the capture handling, not inlining. Open: a partition that gives this without the attribute, and the capture
layout of the 152-byte closure.

