# RE-002 #11389: Wake::wake of a first-wake-time waker (node #115 0x14fbc70)

**Result: one #115 function, 239 bytes, compiled from source and equal to #115 outside relocations
(215 raw-equal bytes; the other 24 are the 6 relocated operands, each bound in comparison.json).** Registered as
node115-wake-elapsed-p09-14fbc70 in research/byte-windows/dep-wake-elapsed-p09.json, component foundation,
dependency vendored-crates. The owner of the function is not established.

## Observations (from #115)
- 0x14fbc70 (239 B, FDE-bounded) is reached only from the 9-byte thunk 0x15e94e0 (add rdi,-0x10; jmp), the
  alloc::task::raw_waker::wake shape of Waker::from(Arc<W>). It has no other direct caller.
- It calls std Timespec::now(CLOCK_MONOTONIC) (0x5c842e0) and Timespec::sub_timespec (0x5c84210), multiplies the
  seconds by 1e9, zeroes the result on Err, and when the u128 fits in u64 does lock cmpxchg from 0 at ArcInner+0x10.
  It then runs the AtomicWaker wake sequence on the state at +0x28 (fetch_or 2, take the waker at +0x18/+0x20,
  lock and ~2, call vtable slot 1) and drops the Arc by reference through a GOT call to Arc::drop_slow.
- The label of this function in its allocation row (hyper WriteBuf remaining, taken from a neighbour) does not
  describe this code.

## Source (harness/wake/src/lib.rs)
ElapsedWaker with fields elapsed_nanos: AtomicU64, waker: AtomicWaker (futures-core), unread: u64 and
start: tokio::time::Instant. Its Wake::wake stores u64::try_from(self.start.elapsed().as_nanos()) with
compare_exchange(0, n, SeqCst, SeqCst) when it fits, then calls self.waker.wake(). The type name, field names and
the unread field at +0x30 are stand-ins. The field types and offsets are the ones #115 reads.

## What decided the bytes (builds in this session; inferences)
- futures-core 0.3.31, the release versions.tsv gives for #115: its AtomicWaker clears WAKING with fetch_and
  (lock and), while 0.3.34 uses swap (xchg). atomic-waker 1.1.2 has the same sequence as 0.3.31, so this function
  alone does not prove which crate supplies the AtomicWaker.
- tokio 1.53.1 time::Instant rather than std::time::Instant: with std Instant the start fields are loaded before
  the now() result is stored (8 differing lines). With tokio Instant the order equals #115.
- A success ordering other than Relaxed: with Relaxed the Arc pointer is not reloaded after the cmpxchg, and #115
  reloads it. SeqCst/SeqCst is one of several orderings that give the same bytes, so the exact ordering is not known.
- The waker type in its own crate with 256 codegen units, so Arc::drop_slow lands in another unit and is called
  through the GOT with the Arc kept on the stack. Control (control.py, cargo default 16 units): 0 of 1 targets.
  This is a build device, not a claim about how #115 was partitioned.

## Reproduce
python3 rebuild.py replays the stored record (bodies.bin, comparison.json) against artifacts/node/115/hl-node,
with flipped-byte, shifted-start and omitted-relocation controls. python3 rebuild.py --build DIR compiles the
harness with rustc 1.95.0 (offline, locked, CARGO_INCREMENTAL=0, ThinLTO) and must equal the stored record.
python3 control.py DIR runs the codegen-unit control. Commands and outputs are in offline.log.
harness/vendor/futures-core-0.3.31 is the published crate (MIT/Apache-2.0), unchanged.

## Unknowns
- Which first-party or library type this is, and who creates it (its constructor and the creator of the Waker).
- What the 8-byte field at ArcInner+0x30 holds.
