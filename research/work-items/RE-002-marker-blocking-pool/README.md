# RE-002 #11387 #3929 · Blocking pool constructors in the startup poller

Foundation / vendored-crates. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2911f2cf6a. Static ELF analysis and independent builds only.

## Evidence at ELF VAs

In FDE 0x2b41b70 both call sites load RSI from the same Location
at 0x6447158, base/src/lu.rs line 116 column 5. The table address
at field +185 and the Cell destructor at +709 distinguish the two
743-byte blocking pool spawn_blocking instances. Both use the
spawn_task GOT operand at +413 resolving to 0x5cf5100.

| Call | Constructor, exclusive end | Task table | Poll | Cell | Stage |
|---|---|---|---|---|---|
| 0x2b428ab | 0x2b3b3e0..0x2b3b6c7 | 0x644a140 | 0x2b2b3f0 | 0x2aae3b0 | 0x2aad5d0 |
| 0x2b420da | 0x2b3d250..0x2b3d537 | 0x6449740 | 0x2b27960 | 0x2aaf040 | 0x2aade80 |

The existing [unit poll](../RE-001-foundation-discard-2b2b3f0/)
and [result poll](../RE-001-foundation-marker-poll-2b27960/)
identify a discarded and returned file marker result respectively.
This build reuses the former's worker.rs including the same 24-byte
capture. Its make and discard closures are ownership probes. The real
file operation and startup semantics are outside this comparison.
Mapping the two compiler objects uses their distinct Cell symbols and
that prior poll evidence. Root bytes alone cannot tell them apart.

## Compiler evidence

Each existing HSE comparison now qualifies, 655/743 raw and 655/655
fixed. We store their single shared unlinked body once. Only the
22 four-byte compiler PC32, PLT32 and GOTPCREL fields per function are
excluded. The reader verifies full STT_FUNC and FDE lengths, CFI apart
from trailing zero padding, LSDA, and rejects a shifted boundary, a bit
flip and a missing field. [Records](records.json) include call bytes,
all bindings, lock and worker hashes, helper comparisons and task tables.

The split build compiles the consumer as a one-unit rlib with LLVM
inline threshold 240. A separate ThinLTO driver provides the allocator,
following the [discard probe](../RE-001-foundation-discard-2b2b3f0/).
It retains both constructors in a single consumer. The thresholds and
unit boundaries are reproduction settings. They do not identify the
node's original flags. Each mode agrees across two builds. Only the
numeric LLVM promotion suffix on the I/O error symbol is removed for
the split comparison, after exact symbol lookup in each object.
Both spellings are preserved in records.json. No code bytes are edited.

* The Cell, Handle (0x2ab55b0), I/O error (0x2ab0780) and both Stage
  destructors qualify. Both calls at Cell fields +37 and +108 select
  its Stage. The error and Stage cleanups use the allocator slot
  resolving to 0x635de30 and resume through 0x63f0a50.
* Each 80-byte table has seven object pointer relocations and matching
  trailing words 88, 32 and 48. All 14 slots qualify from this build
  including CFI and LSDA where present. The schedule function at
  0x2b2d620 is shared, leaving 13 distinct functions. For each table
  the verifier checks 11 method references against the constructor's
  specific Cell and Stage symbols and destinations. This distinguishes
  the two otherwise equivalent join releases as in the
  [join study](../RE-001-foundation-marker-join-2b19ea0/).
  Poll and join additionally require the psABI GOTTPOFF IE-to-LE
  rewrite (Tokio context at -0x1130) and TPOFF32 panic count offsets
  at -0x460 plus each addend. Other fields use the root rules.
* The poll and shutdown slots share cancellation and completion
  symbols within each table. The discard pair at 0x2b32cf0 and
  0x2b39820 and the result pair at 0x2b32ae0 and 0x2b36dd0 qualify
  at 522 and 902 bytes respectively. The two poll cleanup helpers
  at 0x2aaf7d0 and 0x2ab09a0 qualify at 255 bytes each. All six also
  pass CFI, LSDA and applicable TLS checks.
* With the allocator in the consumer binary and threshold 225 the
  constructors still match, but the Stage lengths are 155 vs 186 and
  177 vs 208, and the error destructor is 173 vs 209. Only four slots
  per table qualify. See [offline.log](offline.log). In that control,
  omitting the retained error destructor changes one fixed byte at
  +653 (MOV instead of LEA) for both constructors. With 16 units both
  shrink to 453 bytes.
* No new table method, helper or twin credit. Remaining imports,
  allocator implementation, panic paths, CIEs, full caller, exact
  graph and final link remain open. Next resolve the dynamic waker
  invoked by the join release. No gate changes.

## Reproduce

From the repository root on Linux x86-64 with cached locked crates,
rustc 1.95.0 (59807616e), Cargo 1.95.0 (f2d3ce0bd), Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Use fresh work/blocking-115/{a,b}.
build.sh uses Tokio 1.53.1 full, anyhow 1.0.86, tikv-jemallocator 0.6.0,
ThinLTO, overflow checks and LLVM inline threshold 225. No probe execution.

```sh
p=research/work-items/RE-002-marker-blocking-pool
bash "$p/build.sh" a
bash "$p/build.sh" b
bash "$p/split.sh" a
bash "$p/split.sh" b
python3 "$p/replay.py" >work/blocking-115/replay
diff -u "$p/offline.log" work/blocking-115/replay
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regenerate via replay.py --write and register.py --apply, then stage
the packet and run make catalogue. The registrar preserves both HSE rows
as prior candidates and reuses their IDs.
