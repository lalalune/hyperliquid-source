# RE-012 #3921 | Publication during vault bucket singleton removal

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and reference revision fb9b2c9fbcbdba5e04d36d78c3beeeec7415aeba.
This packet and src/node115-info-vault-summaries-select/l/examples/wake_publish.rs
extend wake-recheck beyond the initial claim. That model lacked the
post-claim queue and could not predict the links or retained head.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, GNU readelf
2.42 and rustc 1.95.0 (59807616e). Only independent Rust runs natively.
No Cargo dependencies. Edition 2021, overflow checks on, opt levels 0 and 3.

```bash
d=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-publish
bash "$d/run.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Runtime logs: offline.log records FDE hashes, relative slots, syscall
  import, two instruction traces (ELF VA, bytes, successor, bucket word)
  and every input (oldest first, owner bit, attempt) with output (word,
  wake address or zero, then cache, newer, older, waiting per node).
- Proof of change: wake-contended connects 0x5bb23e5 and 0x5bb23ee through
  slot 0x64ec150 to [0x5bb66b0,0x5bb678b). Start there with an unheld
  singleton. After 0x5bb66df sets bit one, inject the replacement immediately
  before the first or second 0x5bb6735. Failure with a pointer returns
  through 0x5bb675e to 0x5bb66e9 using the observed word. The +16 walk
  fills +8 backlinks before the bit-zero test. With a holder, 0x5bb6757
  clears bit one and keeps the oldest cached. Otherwise a longer queue
  caches the second oldest, clears bit one in memory and issues the wake
  for the original oldest +24. Its backlink survives. Unchanged singleton
  removal needs two attempts and leaves zero.
- Test results: 32/32 per build including stable and owner-only controls,
  one through eight nodes in nonmonotonic address order, both tag states
  and both publication points. Five mutations rejected for owner test,
  both tag clears, backlink destination and wake flag.

Synthetic replacement snapshots only. In particular a new unheld head
does not imply a single enqueue can produce that state. No scheduler,
syscall execution, ABI equivalence, compiled masks, window registration
or gate claimed. Next connect acquisition and enqueue to these snapshots.
