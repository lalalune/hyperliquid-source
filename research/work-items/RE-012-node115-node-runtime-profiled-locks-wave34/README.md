RE-012 node #115: profiled RwLock writer with call counter, 0x4fcac10 (partial, unmatched same-extent candidate)
================================================================================================================

Target: node #115 (sha256 a6e2897c...5301), function 0x4fcac10..0x4fcb113 (1283 bytes, complete .eh_frame FDE).
Component: node-runtime (its neighbours 0x4fca1c0, 0x4fca680, 0x4fcb120, 0x4fcbe60 and the counted reader 0x4fc2330
are registered as node-runtime profiled-lock code). Only caller: one function with call sites 0x4f1532c and 0x4f15ae2,
behind a lazy thread-local with destructor, which passes its own result slot in rdi.

Status: **partial**. The model is the same length and the same instruction sequence except for one cold block. It is
registered as an "unmatched same-extent candidate", not as a match.

What python3 compare.py shows (numbers from result.json and offline.log)
------------------------------------------------------------------------
- 1283 = 1283 bytes, 269 = 269 instructions, 268 instructions aligned equal (opcodes and operands; displacement values
  masked).
- The one difference: a 6-byte call [rip] to core::panicking::panic_in_cleanup (a terminate pad) sits before the
  write-unlock cleanup pad in the model and after the Option<Out> drop pad in #115. The 60 bytes that differ outside
  relocation fields all lie between offsets 1128 and 1205 (the moved block and the branch displacements across it).
- 1100 bytes raw-equal. Unwind program (CFI) and augmentation equal. The exception table differs in 21 of 100 bytes
  (call-site ranges of the moved pad).
- All 36 relocation fields resolve to the expected #115 addresses: parking_lot RawRwLock/RawMutex slow paths,
  Timespec now/sub, sampler sample_one_in/drain, panic_in_cleanup, rayon in_worker 0x59ec200, the call counter
  0x4770c90, the drops 0x4f35b00 (Option<Out>) and 0x4f34390 (job closure). The eight .LCPI constants equal #115
  data by content. For the four stand-in callees (cases.json stand_ins) the expected address comes from the
  static decode of #115, so for those fields the check only confirms consistency.

Model (harness/, a copy of the RE-012-node115-profiled-locks-02 harness with counted.rs and two additions)
-----------------------------------------------------------------------------------------------------------
- harness/src/counted.rs: CLock layout (the profiled-locks-02 lock plus head[3] and the pair (u64,u64) at 0x18 passed
  to the counter, Profile at 0xb20, enabled flag at 0xb40, pool pointer at 0xb48, data 0x470 B), compute_write with
  writer-tracking swap, Instant timing, sampler with_guard, sample_one_in(50) when enabled and sample_writes, flush of
  the sample mutex, then sampler::finish (stand-in for the counter) and the store of the result.
- The result is written into a caller-owned &mut ManuallyDrop<R> slot after finish (lock::enter_into). An
  sret-returning form (lock::outside, still in the harness for the other cases) makes LLVM keep the slot pointer in
  rax and gives the lock pointer rbx instead of r15. Writing the slot from the wrapper (*out = ...(run())) adds a
  stack copy. Writing it inside compute_write gives the #115 registers and stack layout.
- sampler::with_guard(guard, f) (cross-crate, f(&mut guard) as the tail) is needed. A local helper, an inline block
  or "let r = f(..); drop(guard); r" in the sampler crate all give a different body. Those variant runs are not
  committed; only the committed model is evidence.

Inference, not observed: the source is a node-side compute_write(|data| registry.in_worker(job))-shaped call on a
counted profiled RwLock, with the result written through an out-slot by the thread-local caller. The real names of
the job, the result type Out {NonZeroU64, Arc<_>, String} and the caller are not established.

Unknown / next step: which source arrangement makes rustc create the terminate block after the cleanup pads (MIR
block order of the inlined with_guard / flush cleanups). Candidates: the order of flush and the counter call relative
to the result move, or a different guard scope. The codegen-unit simulator (RE-012-node115-tcp-write-polls) does not
apply: everything is in one function.

Reproduce: python3 compare.py (replay against artifacts/node/115/hl-node), python3 compare.py --rebuild (needs rustc
1.95.0 and the vendored crates; PROFILED_TARGET chooses the target directory). No captured code runs.
