RE-008-i3928-staking-snapshot-step-115
======================================

Node #115 (Linux x86-64, SHA-256 a6e2897c...5301), component staking, issue #3928.

Result
------
`maybe_snapshot` in probe.rs, built from source with rustc 1.95.0 (two rlib crates, flags in
records.json), matches the complete #115 function 0x36cab90..0x36cb1ac (1,564 B, the full
.eh_frame FDE extent) outside 26 relocation fields: 1,460 of 1,460 non-relocation bytes equal,
1,472 bytes raw equal. Every relocation has the planned kind, addend, symbol and the #115
destination. offline.log holds the commands and their full output.

Observations (from #115 bytes, checked by verify.py)
---------------------------------------------------
- Arguments: rdi = store, sil = force flag (tested with test/setne, so a byte that is not a
  Rust bool; the probe uses u8), rdx = &now, rcx = round. Returns bool.
- Store layout: +0x00 L1Map<u64, Snapshot> history (rows of 0x38 B), +0x20 live Snapshot
  (L1Map<[u8; 32], Validator> with 0x68 B rows, then a 12 B chrono NaiveDateTime at +0x40),
  +0x50 period (divisor without a zero check, NonZeroU64), +0x58 active round, +0x60 next round.
  The same history and +0x60 field are read by is_active_validator (0x36c8430, registered).
- Steps: return false if next > round. Bucket = max(timestamp, 0) / period for the live time
  and for now (chrono days-from-CE arithmetic inlined, epoch day 719163). take = active == 0
  and (force != 0 or live map len == 3). Return false if the now bucket is not later and not
  take. Otherwise clone the live map, insert (round, Snapshot { map, old time }) into the
  history (0x3cdad90) and drop the displaced value inline, set active = next if take,
  next = round saturating + 1, live time = now, force the LazyLock at 0x64f01c0 (initializer
  0x1568de0, the argument summary of node115-base build_mode) and drop the result, then while
  the history holds more than 1000 rows and its first key is below active, pop_first
  (0x3ceb2f0) and drop the row.
- Callees: B-tree clone_subtree 0x39221a0, VecDeque clone 0x457fdc0, row-slice drop 0x452bde0,
  B-tree drop 0x3934c80, sdallocx, Once::call, unwrap_failed (btree/map.rs location),
  panic_in_cleanup, _Unwind_Resume.
- Callers: 0x36c93c0 (two sites), 0x2bdf967, 0x54a9cf3, 0x54b6727.

Inferences (what the source had to look like for these bytes)
-------------------------------------------------------------
- The live map and its time are one struct cloned with derive(Clone) field by field: the clone
  is a named binding (`let validators = this.live.validators.clone();`) whose storage stays live to
  the end of the scope. Cloning the whole Snapshot at once is rejected (source control 6).
- The LazyLock force with an unused result is part of the function (source control 7: 1,472 B).
- The map types sit in a second crate (ty.rs), as L1Map sits in node115-base. Two extra users
  of the inner B-tree IntoIter (keep_iter, keep_iter2) keep dying_next and the slice drop out
  of line as in #115.

Not claimed
-----------
- L1Map::insert 0x3cdad90 and L1Map::pop_first 0x3ceb2f0 are ABI contracts; their bodies here
  are placeholders and get no credit. The Validator row type is a layout stand-in (only its
  size and drop shape matter to this function).
- Names, the meaning of force and of the len == 3 test, and the original source text are not
  known. No gate in research/progress.json changes.

Reproduction
------------
    python3 -B research/work-items/RE-008-i3928-staking-snapshot-step-115/verify.py
    python3 -B research/work-items/RE-008-i3928-staking-snapshot-step-115/verify.py --static
    python3 -B -m unittest tests.test_staking_i3928_snapshot_step_115 -v

The full mode needs rustc 1.95.0 and builds twice; --static rechecks the committed body.
