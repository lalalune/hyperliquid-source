# RE-001 #11390 p03 · rayon-core install job at 0x5669040

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate code
(`dependency: vendored-crates`, `vendored-crates:rayon-core`), not first-party credit.

## Result

0x5669040..0x5669154 (276 bytes, a complete .eh_frame FDE) equals one rebuilt post-ThinLTO function outside its
relocation fields: 226 raw-equal bytes, 220 one-bit changes outside the fields rejected (`packet.py --verify`,
[offline.log](offline.log)).

Function: rayon-core 1.12.1 `<StackJob<LatchRef<LockLatch>, F, R> as Job>::execute`, the job that
`Registry::in_worker_cold` injects when `ThreadPool::install` is called from a thread outside the pool. It takes the
closure out of the job, checks `WORKER_THREAD_STATE` (`assertion failed: injected && !worker_thread.is_null()`,
registry.rs 521:21; `Option::unwrap` at job.rs 119:46), runs the inlined user closure, drops the old `JobResult`,
stores the new one and sets the `LockLatch`. Both panic locations equal the z_vendor rayon-core paths of #115.

References (census.json, offline.log): `LockLatch::set` (0x565be80) is equal to the rebuilt function; the GOT calls to
`core::panicking::panic`, `Option::unwrap_failed`, `AbortIfPanic::drop`, `panic_in_cleanup` and
`__rust_panic_cleanup` resolve to the equal functions; the 54-byte assertion text is equal. The one call that
differs is `drop_in_place<JobResult<R>>` (0x5641e30, 352 bytes in #115, 182 here), because R is a stand-in.

## What the bytes fix, and what is a stand-in

- The user closure captures one pointer `p` and returns the first variant of R built from the three words at
  `(*(*p).field_0x450).0x10..0x28` (an `Arc` field at offset 0x450, data after the two counters), stored as
  words 1, 2, 0 of that variant (offset 0x8 gets the word at 0x18, 0x10 gets 0x20, 0x18 gets 0x10).
- R is 0xa0 bytes. Its first variant is the niche value 0x8000000000000000 and `JobResult::Panic` is
  0x8000000000000007, so R has one dataful variant with a capacity niche at offset 0 and five other variants.
- The probe types (`S` with `[u64; 138]` padding, `Inner`, `enum R { A(..), B, C, D, E, Big(String, [u64; 17]) }`)
  reproduce exactly these layouts. They are not recovered node types, and the node code that calls `install` is not
  identified.

## Build

[harness/](harness) uses the crates of [RE-002-node115-rayon-bridge-jobs](../RE-002-node115-rayon-bridge-jobs/README.md)
(rayon 1.10.0, rayon-core 1.12.1, crossbeam-deque 0.8.5, crossbeam-epoch 0.9.21, crossbeam-utils 0.8.23, its prefixed
jemalloc adapter) by path, opt-level 3, overflow checks, ThinLTO, one codegen unit for every crate. The 276-byte body
appears at one unit; the other execute instance of the probe (407 bytes) is the pool-thread variant and is not used.
`bash research/work-items/RE-001-i11390-p03-rayon-install-execute/rebuild.sh <new dir>` from the repository root.

## Method and limits

- packet.py is the RE-001-i11390-p03-kzg-read-scalar script with one addition: initial-exec TLS loads
  (`R_X86_64_GOTTPOFF`) are compared after the static linker's rewrite to `mov reg, imm32`; census.json names that
  rewrite (`gottpoff-ie-le`) so tools/byte_progress.py checks it byte for byte. TLS offsets (-1160, -1120, -1112)
  are read from #115, not predicted.
- The relocation field values are decoded from #115 and their destinations checked against what the object names.
  This is not a linked reproduction.

## Check

```
python3 -B research/work-items/RE-001-i11390-p03-rayon-install-execute/packet.py \
    --packet research/work-items/RE-001-i11390-p03-rayon-install-execute --verify
(cd research/work-items/RE-001-i11390-p03-rayon-install-execute && sha256sum -c MANIFEST.sha256)
```
