# RE-009 #3910: what do the #115 collectors 0x231e880, 0x231ef30 and 0x231eb90 return?

- Component ID: storage (special snapshot builders, RE-009 part-storage-01); the code is rayon 1.10.0
  generic code instantiated for storage rows, so any later window belongs to dependency vendored-crates.
- Target release and full SHA-256: hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main 5de5e7f0fb (no source under src/ changes)
- Claim status: observation (target code run in the offline interpreter, static facts) plus an
  inference on the source shape backed by a 1.95.0 rebuild that is close but not byte-identical.
  No window registration, no progress gate.
- Scope included: 0x231e880..0x231eb8b (779 B), its twin 0x231ef30..0x231f23b (779 B; the bytes
  differ only in 36 bytes of rel32 fields) and 0x231eb90..0x231ef21 (913 B), each a complete FDE, run
  together with RawVec reserve 0x231e050 / finish_grow 0x231dc90 and the LinkedList drop 0x2e4bdc0.
  Excluded: the bridge helpers 0x29fa060 / 0x29fb190 / 0x29fc240 and the filter_map fold 0x24e59e0
  (hooked or not run), the row drops 0x22fc5b0 / 0x2304910 / 0x2315b70 / 0x2e4bb60 (unwind paths only).

## Reproduce

```
sh research/work-items/RE-009-i3910-par-collect/probe.sh [OUT_DIR]          # Rust model, then verify.py
python3 -B research/work-items/RE-009-i3910-par-collect/verify.py            # needs only the pinned binary
sh research/work-items/RE-009-i3910-par-collect/rebuild/rebuild.sh [TARGET]  # rebuild + compare
```

verify.py uses Python 3.12 with the unmodified shared `tools/x86_115.py` and takes about 10 s.
model.rs is std-only (rustc 1.95.0, `-C opt-level=3 -C overflow-checks=on`). The rebuild is
cargo 1.95.0 `--offline --locked`. Every crate in rebuild/Cargo.lock resolves to a path patch to
vendored sources already in this repository: rayon 1.10.0, rayon-core 1.12.1, indexmap 2.7.1 and
tikv-jemallocator 0.6.0, taken from the patch table of src/node115-risk-rank-collect. The node
is never executed; there is no network access. [offline.log](offline.log) and
[rebuild/rebuild.log](rebuild/rebuild.log) are the runs.

## Evidence (ELF VAs)

- Callers: 0x273bbdd calls 0x231ef30 and 0x273bded calls 0x231e880. These are the
  special snapshot builders of RE-009-node115-part-storage-01-proof, which pass the maps at state
  +0x970 / +0x14e0. 0x231eb90 has no direct caller in this packet; an exact-copy record names it
  as a callee of 0x2d55d30.
- Frame (FACTS in verify.py): `Vec::new()` at +0x28 (cap 0, pointer 8). The parallel iterator
  argument is 3 words (slice pointer, slice length, closure capture) and is copied to +0x40. The
  WORKER_THREAD_STATE accessor 0x5bbd780 is called with 0. With a worker, the registry is at
  worker +0x110; without one, global_registry is called through .got 0x64e4e70. The thread count
  is read at registry +0x208. `cmp r14,-1; sete; cmova` gives splits = max(threads, len / usize::MAX),
  min 1. That is rayon's LengthSplitter for an indexed producer.
- Bridge: 0x231e880 calls 0x29fa060(out, len, migrated=0, splits, 1, slice ptr, [len, &capture,
  &zero-sized op]). In 0x29fa060 the bucket stride is 0x60 (`lea (r12,r12,2); shl 5`). Its split
  panic Location decodes to `z_vendor/rayon/src/slice/mod.rs:843:40`
  (IterProducer::split_at). The fold 0x24e59e0 reads a 20-byte key at bucket +0x48, so the producer
  is a slice of 0x60-byte buckets (inferred: IndexMap Bucket with a 64-byte value at +0, hash
  at +0x40 and a 20-byte key at +0x48). The helper passes the zero-sized op inside the iterator
  handed to 0x24e59e0, and the folder is a Vec plus &F. This is consistent with
  MapFolder(Bucket::refs) over FilterMapFolder over ListVecFolder, which is the helper type the
  rebuild names (inference).
- vec_append: lengths are summed over list nodes (next at +0x18, Vec len at +0x10). A carry
  calls panic_const_add_overflow with Location `library/core/src/iter/traits/accum.rs:204:1`. A nonzero
  total reserves through 0x231e050 with element size 0x50 (0x30 in 0x231eb90). Each popped node
  is freed with size 0x28 and its Vec appended with memcpy. The popped Vec's buffer is freed with
  cap x 0x50. The emptied list is then dropped through 0x2e4bdc0 (0x231eb90 inlines this drop).
- 0x2e4bdc0 drops each element slice through 0x2315b70. 0x2315b70 shows the 80-byte row: a niche
  at +0x18 with two dataless values (MIN, MIN+1), a byte buffer (cap +0x18, ptr +0x20), and a Vec
  of 0x58-byte items at +0x30. Each item is either a Vec of 32-byte words or (cap word MIN) a
  BTreeMap/BTreeSet with 0x170-byte leaves, dropped by 0x2474870. These are layout observations;
  field names and meanings are not recovered.

## Implementation and comparison

Target runs: 3 functions x (12 chunk layouts + 25 registry/length combinations + 3 overflow
cases) = 120 vectors. Chunk lists cover empty lists, zero-length and zero-capacity Vecs, cap > len
and up to six chunks / 42 rows. Registries cover worker present or absent and 0, 1, 3 or 8
threads. Slice lengths are 0, 1, 7, 1000 and usize::MAX. Each run checks the helper arguments
(len, migrated, splits, min, slice, &capture). It also checks that every node and chunk buffer is
freed once with its exact size, that only the output buffer stays live, and that cap 0 keeps
pointer 8. The output length, capacity and an FNV-1a hash of the bytes must equal the Python
reference of rayon `vec_append` and `LengthSplitter`. The capacity rule is
max(total, 4), from the reserve on an empty Vec. All three overflow lists panic with add-overflow.

- vectors.tsv: all 120 target results (equal to the reference).
- rust.tsv: model.rs runs rayon 1.10.0's `vec_append`, used unchanged (MIT OR Apache-2.0), over
  std `LinkedList<Vec<[u8; N]>>` built from layouts.tsv with the same fill pattern. The result
  equals the target for all 111 non-panicking vectors (39 distinct layouts).
- Mutation controls (byte patches of 0x231e880, all detected). Unchecked sum: 3 vectors differ.
  cmova -> cmovb: 26. Splitter min 2: 37. Node freed as 0x20: 36. Reserve element size 0x48: 34.
  Thread count read at +0x200: 37.
- Instructions executed: 553 distinct target addresses.

Rebuild (rebuild/): `st.a.par_iter().filter_map(|(k, v)| pick(st, k, v)).collect::<Vec<Out>>()`
over IndexMap<Address, Entry>, with an 80-byte row enum that has the observed drop shape, ThinLTO
and overflow checks. The target body has the shape `collect_extended` takes when par_extend and
vec_append are inlined into it and the LinkedList drop is not. That needs collect_extended and
par_extend in one codegen unit and the caller in another. rustc's -Zprint-mono-items (RUSTC_BOOTSTRAP,
diagnostic only) shows this happens only for some codegen-unit counts of this small crate (6, 7,
10). The committed Cargo.toml uses 7. (In the target, 0x231eb90, with 48-byte rows and a
simpler drop, does inline the LinkedList drop.) Result: 777 B against 779 B, 189 against 188 instructions, 170 of them in equal
runs. The remainder is one move: the target copies the popped node Vec (24 bytes) straight into
the append operand and reloads cap. The rebuild keeps cap in a register and stages the pointer
and length in an extra 16-byte slot, so its frame is 0x98 against 0x88. Moving
LinkedList::pop_front into the same codegen unit does not change this (logged scan, not committed).
Not byte-identical, so no window is registered.

Loop-shape controls (rebuild/variants.sh, rebuild/variants.log; round 5). The rayon source is not
versioned in #115, so the append loop of rayon 1.10.0 `Vec::par_extend` was rewritten in a scratch copy
under work/ and rebuilt at codegen-units 6, 7, 8, 10 and 16: the `for` loop (as shipped),
`into_iter().for_each`, `while let Some(..) = pop_front()` and an outlined `vec_append` helper. None
reproduces the target. `for` and `pop_front` give the same 777 B body (761 B at 10 units). `for_each`
gives 791 B (153 in equal runs). The helper is outlined (220 B at 10 units, no collect_extended
otherwise). At 16 units nothing is outlined. The popped-Vec move is therefore not a loop-shape
difference in the append; the remaining candidates are inlining context in the larger node crate.
This is a negative result only, and the vendored rayon is unchanged.

Related negative result (0x231bc30, PR #12325 packet RE-009-i3910-archive-scan): at
codegen-prepare, the archive rebuild's out-of-line in-place collect has the same IR as a copy
inlined into a user function (`select i1 cap != 0, size != new_size, false`). The only difference
is which successor block follows. When the return block follows, SelectionDAG emits `test/je`
(the rebuild). When the shrink block follows, it inverts the branch to `and; cmp $1; jne` (the
target form). codegen-units 1, 16 and 256 on node115-archive-block keep `test/je`.

## Results and limitations

- 0x231e880, 0x231ef30, 0x231eb90: behaviour equal to the Python reference and to the Rust
  vec_append model on all vectors. Static facts hold, and the 36-byte twin difference is rel32 only.
- Not exercised: the in-loop reserve (0x231eaaa), which needs a list whose lengths change between
  the sum and the appends (impossible for a valid list). Also not exercised: the cap == isize::MIN
  exit (0x231ea32) and all unwind paths.
- No byte identity, window or gate. Which source map lives at +0x970 / +0x14e0 and what F computes
  (0x24e59e0: a B-tree lookup of the key in state +0x1440, then a call through .got 0x64e5f68) is
  still open.

Next question: which source shape makes the popped `Vec` move go straight into the append
operand? Candidates are a rayon or std difference in `LinkedList::IntoIter::next` and
`Node::into_element`, or a different inlining order (par_extend imported at ThinLTO time). Answering
it would rebuild 0x231e880 and 0x231ef30 byte for byte.
