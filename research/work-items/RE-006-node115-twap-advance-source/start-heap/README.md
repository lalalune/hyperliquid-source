# RE-006 i3915 — both TWAP starts push packed due keys

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 880d11b38ace5006574b97b6fc3089a8a71a34e9.

## Reproduce from repository root

```bash
set -e
p=research/work-items/RE-006-node115-twap-advance-source/start-heap
w=work/i3915qh
bash "$p/run.sh" "$w"
for f in trace.log windows.json narrow.hex narrow-push.hex wide.hex wide-push.hex; do cmp "$p/$f" "$w/$f"; done
sha256sum --quiet -c "$p/MANIFEST.sha256"
```

Use Python assertions, GNU binutils and rustc 1.95.0 edition 2021 -O,
checked overflow, 16 codegen units. Use the given path for source locations.
Each pair of rlibs compares identically using the same basename.
Different archive names failed archive equality. A one-unit experiment
produced a 437-byte push against 446 as in heap-bodies.

## Evidence

Change types: non-ui

Proof of change: start-{narrow,wide}-joined used an enqueue counter.
build.py composes those independent writers with queue.rs. Both actual
caller relocations at +0x227 now reference the defined BinaryHeap push
in another object of that same archive. The key copies ID to +0,
nonzero signed packed date to +8, seconds and nanos to +12 and +16,
user to +20. This representation assumes valid dates. The start input
due key at +76 is independent of the event time at +64.

Runtime logs: tests.log and trace.log. Static ELF VA FDEs and complete
disassembly only. Test results: 15 model tests and four tests per variant
including frozen calendar rows. All 288 narrow and 512 wide successes
retain the expected duplicate keys. 736 narrow and three wide failures
leave the expected final counts. Separate 64-key tests per layout exercise
signed dates, unsigned fields, late user differences and ties.

## Controller handoff and limits

windows.json and compiler-only hex use offset zero. At 0x5a10870..0x5a10b05
and 0x5a10b10..0x5a10da5 each start has 626/661 raw equal positions.
Both builds emit the same 438/446 raw push at 0x4ecb990..0x4ecbb4e.
With prior start-stores and heap-bodies placements, S+A-P applied only
to ten and two object fields respectively gives full equality without
masks. One bit flipped at every target position fails equality.
GOTPCREL targets denote slots. Count the shared alloc body once.
These strengthen prior candidates without additional coverage.
External map, cleanup, growth and runtime providers remain boundaries.
Writer bodies differ. No linked binary or gate claim. Next connect
the order insertion after enqueue and validate replacement and promotion.
