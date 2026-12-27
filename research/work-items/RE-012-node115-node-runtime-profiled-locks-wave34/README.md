RE-012 node #115: nine profiled RwLock users (four relocation-qualified, three unmatched same-extent candidates, two extent mismatches)
=======================================================================================================================================

| Window | Bytes | Instructions equal | Outside relocation fields | CFI | LSDA | Registered as |
| --- | ---: | ---: | --- | --- | --- | --- |
| 0x4fcac10..0x4fcb113 | 1283 = 1283 | 268 / 269 | 60 bytes differ | equal | 21/100 bytes differ | unmatched same-extent candidate |
| 0x4fc4e60..0x4fc577f | 2335 = 2335 | 527 / 527 | equal (0 bytes differ) | equal | equal | relocation-qualified window |
| 0x4fc62e0..0x4fc6ac1 | 2017 = 2017 | 432 / 432 | equal (0 bytes differ) | equal | equal | relocation-qualified window |
| 0x4fc6ad0..0x4fc7291 | 1985 = 1985 | 427 / 428 | 12 bytes differ | equal | equal | unmatched same-extent candidate |
| 0x4fc3dc0..0x4fc4766 | 2470 = 2470 | 494 / 494 | equal (0 bytes differ) | equal | equal | relocation-qualified window |
| 0x4fc92c0..0x4fc999f | 1759 = 1759 | 367 / 369 | 68 bytes differ | equal | equal | unmatched same-extent candidate |
| 0x4fc4770..0x4fc4e56 | 1770 / 1766 | 347 / 350 | 522 bytes differ (after the 4-byte shift) | differs (4-byte shift) | differs | extent-mismatch candidate (no byte credit) |
| 0x4fc99a0..0x4fca1bb | 2075 = 2075 | 370 / 370 | equal (0 bytes differ) | equal | equal | relocation-qualified window |
| 0x4fcb590..0x4fcbe58 | 2261 / 2248 | 355 / 443 (443 / 443 aligned) | not comparable (lengths differ) | differs | 76 bytes differ | extent-mismatch candidate (no byte credit) |

All numbers come from result.json, written and replayed by compare.py (offline.log).

0x4fc4e60: L1Map value search under the read lock
-------------------------------------------------
- Same lock type and scope-closure form as the matched RE-012-node115-profiled-locks-02 reader r_4fbebe0 (closure
  environment {&lock, &u32, &site}, enabled flag at +0x718, so the protected value is 0x68 bytes). The value starts
  with an L1Map (harness/src/l1map.rs, after RE-009-node115-abci-locus-msc-field/probe/base_l1map): Large(BTreeMap)
  stored behind the VecDeque capacity niche (isize::MIN at +0x6b0), Small(VecDeque of 24-byte pairs).
- The closure is lock.timed(allow, &site, |g| g.map.iter().any(|(_, v)| *v == value)) (harness/src/l1reads.rs). The
  pair is 24 bytes with the u32 value at +0x14. The out-of-line btree Iter::next instance in #115 (0x5135060, its
  registered label names the L1Map crate as instantiating crate, with layout-equivalent type arguments [u32; 5] and
  [u32; 1]) is modeled by an inline(never) stand-in l1map::large_next. The key type is modeled as [u32; 5] (20 bytes,
  four-aligned); its real type is not established.
- Observed: declaring the iterator enum with Small before Large is required. With Large first the model is 2399 bytes
  (LLVM duplicates the 3-instruction test block into both iterator arms). That variant run is not committed.
- All 44 relocation fields resolve to the bound #115 targets (parking_lot shared-lock slow paths, Timespec now and
  sub_timespec, sampler sample_one_in / record / MODE, the REPORT lazy value and its Once::call, panic_in_cleanup,
  _Unwind_Resume, 0x5135060), and the .LCPI constants equal #115 data by content.

0x4fc62e0 and 0x4fc6ad0: L1Map collections under the read lock
---------------------------------------------------------------
- Same lock and value type as 0x4fc4e60, in the form of the matched profiled-locks-02 reader r_4fc5780
  (compute_read(f, site) with the result in rdi, the lock in rsi, the site by pointer in rdx, kept out of line by
  an outer caller w_4fc62e0 / w_4fc6ad0).
- Both build the L1Map iterator on the stack and pass it by pointer to an out-of-line Vec::from_iter instance:
  0x5acc1a0 for 0x4fc62e0 (iterator 0x50 bytes: the L1Map iterator plus a pointer to the guarded value, captured by a
  filter predicate; elements of 20 bytes, from the dealloc size cap*20 in the cleanup) and 0x5accc80 for 0x4fc6ad0
  (iterator 0x48 bytes, no capture; elements of 24 bytes). The collection is modeled by an inline(never) stand-in
  l1reads::gather. The predicate and map closures are inside that out-of-line call, so their contents are not
  observed here. The filter on 0x4fc62e0 is a placeholder with the observed capture.
- 0x4fc6ad0: the only difference is that #115 copies the Vec pointer into rdi at the top of one cleanup pad
  (4fc71fc), while the model copies it after the capacity test. Element types [u32; 5] pairs and [u64; 3], and two
  closure spellings, give the same result. Those variant runs are not committed.

0x4fc3dc0: chain configuration set membership under the read lock
------------------------------------------------------------------
- Same Lock<S> as 0x4fc4e60 with a 0x470-byte protected value (enabled flag at +0xb20 = data +0x6b0 + 0x470). The
  value holds a record pointer at +0x450 (+0xb00 in the lock, the same load as the record load of the matched
  greeting readers). Closure environment: &lock, &key, &site in that order. Binding the key before the site in the
  scope closure gives that capture order (with the site first the [rdi+8] / [rdi+0x10] loads swap and 39 bytes differ).
- Observed operation: the chain byte record+0x170a goes to the GOT call 0x46f3fc0 (l1-shared ChainExt::chain_config),
  whose result starts with a BTreeMap (root, height, len); a btree Iter over it plus one captured pointer
  (record+0x18f8; 0x50-byte iterator) is passed by pointer to 0x451d7f0 (BTreeSet<[u8; 20]>::from_iter); then an
  inlined BTreeSet search with a 20-byte memcmp against the key, and the set is dropped by an inlined IntoIter loop
  over dying_next 0x51dc470. The closure returns the bool.
- Model (harness/src/chainreads.rs): lock.timed(allow, &site, |g| collect_set(chain_config(rec.chain).map.iter()
  .filter(move |(k, _)| *k != own).map(|(k, _)| *k)).contains(key)). collect_set is an inline(never) stand-in for
  0x451d7f0 and chain_config a stand-in in the sampler crate (GOT call). The map value type (u64) and the filter
  predicate are placeholders: they run inside 0x451d7f0 and are not observed here; only the capture
  (&record.member at +0x18f8) is.
- Build condition: a second never-inlined consumer of BTreeSet<[u8; 20]> (chainreads::listed, into_iter().collect())
  is needed for the set drop to be inlined as in #115; without it the model is 2121 bytes with an out-of-line drop
  call (variant run not committed).
- With chainreads.rs in the harness the four L1Map/chain readers share one codegen unit whose anonymous constant for
  the REPORT Once closure data is numbered .3 instead of .0, so the shared binding for anon .3 now names 0x6411220
  (the old .3 binding 0x64b0c18 bound no stored field). Bodies, CFI and LSDA of the earlier cases are unchanged;
  only these codegen-unit-local symbol names in their relocation records moved. Adding r_4fc92c0 renumbered the .LCPI constant labels
  in the records of 0x4fc4e60 and 0x4fc3dc0 in the same way (same constants, same bound data).
- Adding chainreads.rs and the sampler chain_config left the four earlier model bodies unchanged (compare.py
  --rebuild reproduces them; result.json entries 0-3 are unchanged).

0x4fc92c0: encoded message handed to a peer entry under the read lock (partial)
-------------------------------------------------------------------------------
- Same Lock<S> with a 0x38-byte protected value (enabled flag at +0x6e8). Closure environment: &lock, &key, &message,
  &description, &site. Only caller: the foundation lock scope 0x4f1f550, called from consensus 0x5a7c4d0
  (node/src/consensus/server.rs:459), which passes the lock inside an Arc (+0x10), a 20-byte peer key (skipped when
  equal to its own key at +0x160), a 0x178-byte message (dropped afterwards by 0x5a4bfb0) and a formatted String.
- Observed operation: the key is copied to the stack, then the net_utils tcp/write.rs outlined encode wrapper
  0x58610b0 is called as (sret Vec<u8>, &message, blocking = false, description ptr, len), the Vec is moved into a
  0x28-byte ArcInner (strong 1, weak 1) and 0x57e77f0 is called with (&protected value, &key copy, Arc). 0x57e77f0
  searches an L1Map keyed by 20-byte keys and reads the clock: the protected value is used through a shared reference
  under the read lock, so it has interior mutability or the callee only reads. The closure returns ().
- Model (harness/src/chainreads.rs): lock.timed(allow, &site, move |g| deliver(g, *key, frame(msg, description))),
  frame = Arc::new(encode(msg, false, description)); encode and deliver are inline(never) stand-ins for 0x58610b0 and
  0x57e77f0. 1759 = 1759 bytes; 367 of 369 instructions aligned equal; 68 bytes differ outside relocation fields,
  all from one move repeated in the two timing branches: the model computes lea rdi, [rbx + 0x6b0] (the guarded value)
  before the four Arc stores, and the node computes it after them, just before the call. CFI, LSDA and augmentation
  equal; 51 of 51 relocation fields bound.
- Variants with the same result (not committed): key copied into a local before frame, Arc::new written inline, an
  inline Peers::relay method, a protected value of AtomicU64 words. Building frame before copying the key gives
  1734 bytes. Registered as an unmatched same-extent candidate.

0x4fc4770: counted read whose operation runs on a rayon pool (partial)
--------------------------------------------------------------------
- Owner: node-runtime. Direct callers are the foundation lock scope 0x4f253f0 (0x4f25468, 0x4f25c36). That scope is
  called from transport net_utils rw_lock.rs maybe_block_in_place 0x4e47060, which is called from the node-runtime
  state publisher read counter 0x5648400 (call sites found by scanning .text for direct calls).
- Lock layout: the counted lock of 0x4fcac10 (counted.rs CLock: RwLock at +0x6a8, tracking at +0x28, sample flag
  +0x6a0, call counter profile +0xb20, enabled flag +0xb40) over a 0x470-byte value whose record pointer is at +0x450.
  Closure environment: &lock, &owner, &site. The owner holds a rayon ThreadPool (Arc<Registry>) at +0xb48.
- Observed operation: rayon_core Registry::in_worker inlined (WORKER_THREAD_STATE accessor 0x5a39880, then inline run,
  in_worker_cross 0x59e8b20, or in_worker_cold through LocalKey::with 0x4f09eb0 on LOCK_LATCH 0x64b7070). The op copies
  record fields into a 0x40-byte value and calls chrono Utc::now (0x1629690) into its last 12 bytes. Then the read
  unlock, the one-in-50 sample, the blocked-writer recorder 0x4771f70 and the call counter 0x4770c90 (sampler::finish).
  There is no slow-read report.
- Model (harness/src/installs.rs, real rayon-core 1.12.1 and chrono 0.4.38 with the now feature):
  lock.counted_read(allow, &site, move |g| owner.pool.install(move || status(g.record))), with
  Status { c, d, e: u64, ab: (f64, f64), f: DateTime<Utc>, now: DateTime<Utc> }.
  What decides the layout, from build results: rec+0x60 is a 12-byte DateTime copied whole, so it is stored before
  the Utc::now call as in the node. The 16-byte pair at R+0 is one (f64, f64) field declared after c, d and e: rustc
  puts it first in the layout, and the declaration order gives the node's store order and its SSE domains. The owner's
  leading words are atomics (not Freeze), so the pool pointer is reloaded in each tracking branch as in the node.
- Result (result.json entry 6): 1770 against 1766 bytes, 347 of 350 instructions aligned equal, all 38 relocation fields
  bound, augmentation equal. The one difference is the record test after the unlock: the node computes
  setne al (tracking present) ; test r13b, al ; je, and the model computes sete al ; xor r13b, 1 ; or r13b, al ; jne.
  CFI and LSDA differ only through the 4-byte shift.
- The counted read is shared with 0x4fc99a0, which matches exactly with this tracking-first let chain, so the source
  stays as it is. Other spellings of the test tried for 0x4fc4770 do not reach the node form either (none committed):
  blocked-first let chain (two branches), tuple match, Option::zip, nested if, a separate inline helper,
  &self.tracking, is_some with unwrap_or_default, non-short-circuit &. The form follows the surrounding code
  (inlining or codegen unit), not the spelling. The next step is the codegen-unit simulator.

0x4fc99a0: counted read through the out-of-line Registry::in_worker 0x59ed8f0
---------------------------------------------------------------------------
- Owner: node-runtime. Direct callers are the foundation lock scope 0x4f2a840 (0x4f2a8b8, 0x4f2b086). That scope is
  called from transport net_utils rw_lock.rs maybe_block_in_place 0x4e45700, which is called from the node-runtime
  replay read counter 0x5647da0 (callers.py in offline.log).
- Same counted lock and counted_read as 0x4fc4770 over the same 0x470-byte value. Closure environment: &lock, &owner,
  &claim, &kind, &site. The operation runs through 0x59ed8f0, the Registry::in_worker instance that has the operation
  inlined (owners table: node-runtime, node/src/node.rs:1023). It is called with (sret, owner pool registry =
  [owner+0xb48] + 0x80, &{claim, kind, &value}) and returns a 0x58-byte value. Its two owned byte buffers are dropped
  by 0x4f2fdd0 on the unwind paths of the read unlock.
- Model (harness/src/installs.rs r_4fc99a0): lock.counted_read(allow, &site, move |g| counted::install(&owner.pool[16],
  move || sign(claim, kind, g))), with the inline(never) install stand-in of 0x4fcac10 bound here to 0x59ed8f0 and
  Signed { a: Vec<u8>, b: Vec<u8>, n: u64, h: [u8; 32] }. The operation itself (sign) is a stand-in inside install,
  so it is not compared. The field types after the two buffers are not established (only their 0x28-byte size).
- Result (result.json entry 7): 2075 = 2075 bytes, 370 of 370 instructions equal, 0 bytes differ outside relocation
  fields, CFI, LSDA and augmentation equal, 36 of 36 relocation fields bound (rayon stand-in 0x59ed8f0, drop
  0x4f2fdd0, parking_lot, Timespec, sampler sample_one_in / record / finish 0x4770c90, panic_in_cleanup,
  _Unwind_Resume). Registered as a relocation-qualified window.

0x4fcac10: profiled RwLock writer with call counter
---------------------------------------------------

Target: node #115 (sha256 a6e2897c...5301), function 0x4fcac10..0x4fcb113 (1283 bytes, complete .eh_frame FDE).
Component: node-runtime (its neighbours 0x4fca1c0, 0x4fca680, 0x4fcb120, 0x4fcbe60 and the counted reader 0x4fc2330
are registered as node-runtime profiled-lock code). Only caller: one function with call sites 0x4f1532c and 0x4f15ae2,
behind a lazy thread-local with destructor, which passes its own result slot in rdi.

Status of 0x4fcac10: **partial**. The model is the same length and the same instruction sequence except for one cold block. It is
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

0x4fcb590: write lock around a request apply, returning the exchange freeze status (partial, extent mismatch)
------------------------------------------------------------------------------------------------------------
Observed in #115 (static disassembly):
- Lock layout as the uncounted profiled-locks-02 Lock with a 0x470-byte protected value (enabled flag +0xb20,
  sample_writes +0x3f8, write lock +0x6a8, data +0x6b0, exchange record pointer at data+0x450). Closure environment:
  a 32-byte request by value at +0 (its cleanup drop is 0x4f32fa0, a Vec of Vecs) and the lock pointer at +0x20.
- Write path: writer stamp swap, exclusive lock, Instant timing, then the operation 0x56186c0(sret, &{request,
  &mut data}) (registered abci label: ABCI apply flag and lazy argument-cache guard).
  The [timed return check](../RE-012-i3927-freeze-return-115/) finds stores through +0xf8.
  The 0xa8-byte Applied in this experiment models only a prefix. The ABCI model uses 0x100 bytes.
  The writer retains the vector at +0x18 (0x38-byte reply bundles). It drops the first vector
  of 0x168-byte items (item drops 0x5b1d0f0 at +0, 0x5b232a0 at +0xf0), calls 0x4f33990 on
  +0x30 and handles the two allocations behind the capacity niche at +0x78 (neg/jo/jae).
- Then, on the exchange record: height (+0x28); if scheduled_freeze_height (+0x1c58/+0x1c60) is Some, the base
  LazyLock at 0x64f01c0 is forced and the flag is freeze == height; the record pointer is reloaded; x18, height,
  the DateTime at +0x60 and +0x39d8 are read; if the option is Some, assert freeze_height >= height (message
  "assertion failed: freeze_height >= self.locus.context.height()", 0x3e bytes) and a second flag freeze == height.
- The 0x50-byte result plus wait and held seconds pass through the sample_one_in(50) step as one tuple (copied to
  the stack and back around the call), then the sample mutex flush and the slow-report check, then the result is
  returned by sret.

Model: harness/src/freezes.rs and Lock::compute_write_sampled in harness/src/lock.rs.
- Outcome = {events: Vec<Ev>, at: (bool, u64), status: Status {x18, height, time: DateTime<Utc>, x39d8, frozen}}
  (layout-equivalent; real names unknown). The struct expression moves events last; at = (freezing, height).
- Exchange::at_freeze carries no inline attribute: with #[inline] or #[inline(always)] the second option test is a
  byte compare against 0 instead of the dword compare against 1 that #115 has.
- compute_write_sampled passes the (result, wait, held) tuple through finish_write and uses sampler::with_guard.
- The operation 0x56186c0 is an inline(never) stand-in freezes::apply taking (Req, &mut Engine) by value.

The stored instruction alignment in `result.json` pairs 355 of 443 instructions.
It reports 66 agreeing references, three wrong destinations and one unpaired
operand. This is an alignment artifact. In particular the three cleanup
calls occur in the same relative order in both functions.

`test_freeze_references_in_instruction_order` decodes the complete functions
separately, collects RIP-relative memory operands and direct calls, and
pairs the 70 sites by ordinal before examining any destination. Each source
field must be a declared relocation of the right form. Mnemonics and
operand forms match at all 70 sites. Sixty resolve to their specified
bindings and ten reference equal constant data. These are the four fields
whose mapping differs from the stored instruction alignment (decimal byte
offsets relative to each start):

| Reference | Object | #115 | Resolved address |
| --- | ---: | ---: | --- |
| sampler MODE | 1474 | 1465 | 0x64f06c0 |
| RawMutex::unlock_slow | 1966 | 1953 | 0x5bb5650 |
| panic_in_cleanup | 1974 | 1961 | 0x1680cab |
| RawRwLock::unlock_exclusive_slow | 2043 | 2030 | 0x5bb35f0 |

This is an operand check for this pair only. It does not imply identical
control flow or cleanup behavior. The model still spans 2,261 bytes against
2,248. The stack frame is 0x158 versus 0x1c8 and the exception tables differ
in 76 bytes. Register allocation, sample mutex address hoisting and the
DateTime store order still differ. The original comparison stays intact.
Owner: node-runtime (only caller 0x4f122c0 <- 0x5a6e1e0, the node replay/apply loop). Registered with comparison_mode
extent-mismatch and no byte credit.

Shared harness: the cases build from one harness; adding l1map.rs and l1reads.rs left the 0x4fcac10 model bytes
unchanged, and adding the two collection readers left the 0x4fc4e60 model bytes unchanged, and adding freezes.rs and compute_write_sampled left all eight earlier model bodies and exception tables unchanged (compare.py --rebuild requires model.json to be reproduced exactly).

Reproduce: python3 compare.py (replay against artifacts/node/115/hl-node), python3 compare.py --rebuild (needs rustc
1.95.0 and the vendored crates; PROFILED_TARGET chooses the target directory). No captured code runs.

### Offline rebuild and compiler-local names

A fresh Linux x86-64 Rust 1.95.0 build reproduced all nine function bodies,
CFI programs, augmentations and exception tables. Of 419 relocation entries,
185 used a different symbol spelling. Six fields switched anonymous ordinal
3 to 0, with both rules binding to 0x6411220. Offsets, relocation kinds,
addends and recorded constant bytes were unchanged.

`compare.py --rebuild` checks a one-to-one mapping over the full packet.
Changed Rust spellings must demangle identically with GNU binutils
`c++filt -s rust -i`. Changed relocation names must retain the same
binding or identical recorded data. Anonymous labels are local to the
build and constant-pool indices retain their entry number. The verifier
then replays the original names for comparison with the published JSON.
This preserves the existing partial results, including the 13-byte size
difference at 0x4fcb590. No registry or gate changes.
