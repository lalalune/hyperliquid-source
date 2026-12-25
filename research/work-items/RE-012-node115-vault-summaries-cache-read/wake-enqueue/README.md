# RE-012 #3921 | Can the vault slow lock produce the competing queue?

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference e8f182def002834f4ad3df78c1612e2a3cc76654. Only this
packet changes. Previous wake-publish directly supplied the replacement
word and queue. Here the competing callers construct both in shared
interpreter memory while the first releaser is suspended.

## Reproduce

Linux x86-64, Python 3.12.3, GNU readelf 2.42, rustc 1.95.0 (59807616e).
From repository root run

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read
(cd "$p/wake-publish" && sha256sum -c MANIFEST.sha256)
bash "$p/wake-enqueue/run.sh"
(cd "$p/wake-enqueue" && sha256sum -c MANIFEST.sha256)
```

Rebuild the same standalone wake_publish.rs with overflow checks, edition
2021, opt 0 and 3. Only reconstructed Rust executes natively.

## Evidence

- Change types: non-ui
- Runtime logs: offline.log has FDE hashes, relocations, ELF VA traces
  (bytes, successor, shared word), and rows in wake-publish format.
- Proof of change: suspend [0x5bb66b0,0x5bb678b) at either singleton
  removal CAS. Enter the competing vault edge at 0x5bb2214 with R14
  pointing to the bucket. Call 0x5bb221b uses RELATIVE 0x64ec160 to
  [0x5bb6790,0x5bb68d9), the existing RE-002 parking-lot-link window.
  The first competitor sets bit zero at 0x5bb67cb and returns to
  0x5bb2221. Each later caller sees a held pointer, skips spinning,
  initializes a poisoned stack waiter at caller RSP minus 88 and
  publishes it at 0x5bb687a retaining both tag bits. Stop before
  call r13 at 0x5bb68b7 with syscall arguments 202, waiter+24, 128,
  1, 0. The syscall slot uses a sentinel and the unused yield slot zero.
  Optionally resume the holder at the miss release 0x5bb23a7. Its
  byte-checked XADD drops bit zero while bit one suppresses another
  slow release. Resume the original CAS and compare every link, flag,
  retained word and wake address to Rust.
- Test results: 24/24 per build with one to six new waiters, both
  suspension points, holder retained or released. Five mutations
  rejected across acquisition, flag, forward link, tag preservation
  and wait operation. The initial OR 1 to OR 3 mutation passed because
  bit one was already set. Retained as a neutral control.

The schedules join selected basic blocks with independent register sets.
Initial singleton, intervening holder work and transitions into these
edges are assumed. No kernel calls, live scheduling, full contention
proof, additional byte comparison, normalization, registration or gate.
Next test a lost enqueue CAS and the ensuing reload at 0x5bb67c0.
