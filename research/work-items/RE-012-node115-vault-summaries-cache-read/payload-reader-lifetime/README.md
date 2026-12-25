# RE-012 #3921 | Which vault collector runs under a shared read and what survives release?

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source base 5e38f33b570c64a69e341496450d547fb2e663db.
Only this directory changes. The preceding equal-count-selection comparison
forced two collector entries and skipped the lock regions. This replay
follows the untracked payload's own acquisition, collector and release
edges on a single synthetic machine through future completion.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e), from repo root

```bash
set -e
p=research/work-items/RE-012-node115-vault-summaries-cache-read/payload-reader-lifetime
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The parent replay builds src/node115-info-vault-summaries-select twice
offline with Cargo.lock and release settings, then compiles the independent
batch driver with thin LTO and overflow checks. Same Rust row hash and
six cached parent fixtures as ../equal-count-selection. Only the reconstructed
Rust runs natively. offline.log records FDE hashes, a payload trace with
instruction bytes and successor ELF VAs, and case rows giving initial,
held and final word, fixture index and compared output SHA-256.

## Observations and comparison

- Change types: non-ui
- Proof of change: on entry to [0x2a4a560,0x2a4ac50) vary only the
  lock word at cache +0x6a8 after the preceding length read. At 0x2a4a5d1
  bit 3 and at 0x2a4a5d7 the unsigned threshold 2^64−16 govern the fast
  attempt. The cmpxchg at 0x2a4a5f8 adds 16. With elapsed tag one and
  +0x128 set to 1000000000, execution reaches 0x2a4a67a then the direct
  call 0x2a4a6af to [0x235d840,0x235db58). The collected vector is
  staged at stack +0x70. At 0x2a4a6e7 the interpreter checks the five
  bytes, address and −16 operand and models a local XADD. AND immediately
  replaces flags. The masked old word misses the wake branch at 0x2a4a6f8.
  Through 0x2a4a8a4 the 32-byte cache header returns to its initial value
  and all 24 staged bytes survive, including length copied via 0x2a4a7f3.
- Test results: per build 60/60 Rust comparisons (initial words 0, 16,
  48 and 2^64−32 times five clocks and three leader choices). Three
  slow entries (8, 24, 2^64−16) stop at 0x2a4a5e2 with unchanged header.
  Four in-memory corruptions rejected per build alter acquisition stride,
  release delta, release address and length reload respectively.

The large words test arithmetic boundaries only. No contention schedule,
tracking, real timers, allocator, equity provider, slow helper, HTTP bytes
or full-function compiled comparison. No masks, registry addition or gate.
Next resolve the wake edge at 0x2a4ab18 when the old word masks to 0x12.
