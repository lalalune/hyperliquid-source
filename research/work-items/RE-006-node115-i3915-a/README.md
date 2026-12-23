# RE-006 #3915 · Enabled crossed-book diagnostic on #115

What survives the mode switch, and can a price error hidden from the first
FIFO traversal still fail a later check? Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base main `bf0aa906413e5f939677e90712503e713629347f`.

The supplied lalalune #3915 acceptance text is partly stale. Main already has
RE-006-node115-book-insert-order-direct-115 and modify replays. The enabled
diagnostic remains a valid bounded question. RE-006-node115-orderbook-behavior-emulation
covers mode zero. RE-006-node115-level-check-518f240 analyzed the inner check.
This adds an independent Rust implementation of the two passes with a
Book adapter and differential evidence including divergent heads and cursors.
No live issue metadata was queried. No identity window or gate change.

## Evidence

- Change types: non-ui
- Test results: Python 3.12.3, rustc 1.95.0 (59807616e), Cargo 1.95.0
  (f2d3ce0bd). 22 traces per copy agree, both instruction mutations rejected.
  `make doctor` completed. `make verify` verified target signatures then
  stopped on the existing tools/elf_index.py packet digest mismatch.
- Proof of change: audit.rs uses node115-orderbook Book::append_resting,
  cancel_order, best_order and next_resting_order. It builds a separate
  logical view from the operation stream, without target trace input.
  compare.py reuses RE-006-node115-whole-match-call/replay.py and tools/x86_115.py
  to interpret placement 0x58fc770 and cancellation 0x58e0280 on synthetic
  state. It compares ordered observations independently of Rust and requires
  exact equality across both copies and Rust. Native target execution excluded.
- Runtime logs: [offline.log](offline.log), generated with the following
  repository-root commands. Cargo builds offline with two jobs and a locked
  path dependency graph. The SHA is checked before interpretation.

```sh
set -e
p=research/work-items/RE-006-node115-i3915-a
bash "$p/replay.sh" > work/i3915-a.log
diff -u "$p/offline.log" work/i3915-a.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The replay checks FDE bounds against the ELF and verifies direct calls at
0x555e914 and 0x555e0e5 within 0x555d440. Both callers clear esi. We supply
nonzero mode explicitly to [0x58e74c0,0x58e8968) and [0x58e8970,0x58e9e18).
Sites below use the first copy. The second has the same relative probe offsets.

* At 0x58e7515 the BBO words precede the decrement and unsigned comparison.
  A zero bid or zero ask bypasses the crossed branch, including a synthetic
  populated zero ask. Equal nonzero prices and inversion reach the panic
  call at 0x58e893b before the parallel callback. The fixture changes a
  level key in place to avoid matching it away.
* At 0x58e8206 and 0x58e8466 each level starts a new chain from +0/+8.
  The slot stride is 0x110. An index at length or tag 2 ends that chain.
  The signed check at +0xb0 is on price, corroborated by the placement
  reader and independent size changes at +0xe0. The latter accumulates
  unsigned per level. Exact MAX succeeds without a callback. Each later
  positive addition after saturation calls again. We observe rax after
  normal addition or overflow repair. No persisted total is inferred.
* After both halves, calls at 0x58e86db and 0x58e887e reach 0x518f240.
  At 0x518f790 the independent +0x20/+0x28 cursor selects the second
  walk. In bad-head, ask 101 is skipped first and fails at 0x518f807.
  In cursor-only the first chain ends after 100 but the second begins
  at 104 and fails. Both failures use the same location as 0x58e85c8.
* In the log L identifies side and absolute key, @ the first-pass OID,
  + the running size, check the inner call and ~ its visited OID.
  The last two lines invert conditions in interpreter memory only.
  The restored decoder reproduces the original final trace.

## Inference and limits

The Rust view uses OIDs for live references and assumes the cached cursor
starts at the head for these plain resting fixtures, tested against the
second traversal. Missing references model out-of-range and vacant slots.
The cycle budget protects only the model. The target's malformed enum
tags, cycles, priority-ring scans, B-tree promotion and different cursor
initialization policies remain outside the comparison.

The parallel IndexMap calls 0x5b5bde0 and 0x5b5bc90 are recorded and stubbed
because the interpreter reached an unmodelled indirect call at 0x5c8198d
in runtime setup. The overflow callback is recorded with argument checks
and stubbed. Panic traces stop before the panic call. Standard whole-call
allocator, libc and logging stubs remain. This isolates serial behavior
with empty auxiliary queues. It does not establish callback effects,
production enablement, full state equivalence, or compiler identity.
