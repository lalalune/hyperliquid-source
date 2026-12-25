# RE-001 #11358 · Referrer iterator release and both row calls

Foundation / node runtime. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 67ada91bc43da8c6e202f9e22daa8b35fd7f532f. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The sibling tree-intake packet ends at 1cdf1c2.
Here the resulting four words enter 282b7e0..282b8a0. Its FDE,
caller FDEs, LSDA bytes and complete iterator instructions are in
trace.txt. Coordinates are linked VAs, subtract 4096 for text offsets.

* Normal exit passes rsp+320 directly. Neither this call nor 23b5ae5
  has a local landing pad. On the separate cleanup path 1cdf6c7
  passes rsp+240 to 1c58ed0, which adds 80 and calls the same iterator
  drop. After return or via pad 1c58f08 it sends the pending value
  at +24 to 1c5e2e0 only for unsigned head <= 2^63+1. Both markers
  from intake bypass this call. The wrapper call at 1cdf6c7 itself
  has an action-1 entry. These are static edges only.
* The count at 282b810 is one plus ((end-cursor) >> 4) times the
  inverse of five modulo 2^64. For integral 80-byte rows this is
  one plus the remaining row count. R15 advances ahead of the call
  and R12 already excludes the attempted row from the remaining work.
  LSDA 23e1d8 directs 282b81d to 282b856. That path saves the exception,
  starts at R15, calls 282b86c for each successor and resumes at
  282b895 after conditional deallocation. Another failure has action
  1 and pad 282b89a. Both exits use base and 80 times capacity via
  slot 64df4a0 resolving to 635de30, skipping zero capacity.

## Implementation and comparison

The existing Rust 1.95.0 sysroot comparison in
RE-002-i3929-sysroot-peer-relocations/comparison.json record 120
has 184/192 raw equal bytes in placed.bin at offset 53114. Its two
remaining R_X86_64_PLT32 fields at +62 and +141 are zero. For each
candidate independently compute S - 4 - P at each field address P.
All other bytes retain the prior placement. No normalization masks.

* S = 24b66c0 (snapshot row with 24-byte prefix) gives 186/192.
* S = 2783ba0 (node115-xcopy-2783ba0, same layout) gives 192/192.
  Both ordinary and cleanup calls select this instance. The resulting
  SHA-256 is a5061aa275c5f1421b786420f07697212ebedf398a72a16388c5faf8d9aec909.

This is retrospective call binding after inspecting the linked targets.
The addresses distinguish two equivalent implementations. Layout alone
cannot predict which instance the linker chose. Controller can annotate
node115-rust-tls-rt-rust-alloc-282b7e0 with these destinations. Retain
its original comparison until independently justified placement. No
additional registered bytes, new build or acceptance gate requested.

## Reproduce

Test results: Linux x86-64, Python 3.12.3 assertions, Capstone 5.0.7
Intel. From repository root with sibling intake and unwind readers run

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-iterator-release
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt includes unmasked differences and static event
checks. Four exhausted inputs and 17 synthetic marker positions passed.
All 136 single-failure continuations matched the independently enumerated
suffix, release and exception token. Eight mutations rejected across
cursor, arithmetic, strides, capacity, both release sizes and resume.
Base make verify passed. Catalogue check reported stale components.json.

## Limits

The transfer model projects out prologue saves and restores. Calls are
opaque ABI events. Injected markers and failures test internal branches.
No actual node execution, proven double-failure behavior, real state,
container or whole-ELF claim. Next trace displaced nested rows at
1cded34 through 1cdf604 to the pending-value wrapper.
