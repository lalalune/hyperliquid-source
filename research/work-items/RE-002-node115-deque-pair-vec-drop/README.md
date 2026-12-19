RE-002 · node #115 Vec drop of nested deque-or-B-tree pairs rebuilt (3 copies); the matching from_iter is not yet
=================================================================================================================

- Component ID: rust-alloc dependency code (issue 11390, part of 3929); owner foundation (every caller is a
  registered foundation window).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) standard library; probe in [probe/](probe/).
- Claim status: observation for the byte comparisons and target facts; inference for the stand-in types.
  Partial for #11390: no gate change.
- Scope included: the three unregistered 404-byte FDEs 0x2324580, 0x3da5080 and 0x5b4f8c0. Scope excluded, reported
  only: the six unregistered 1,133-byte FDEs of the 0x2344d70 family (`Vec::from_iter` over `vec_deque::IntoIter`
  of the same element shape), which this probe does not reproduce.

Evidence
--------

Target observations, re-derived by [verify.py](verify.py):

- 0x2324580, 0x3da5080 and 0x5b4f8c0 are 404-byte FDEs with identical code outside call and GOT displacements.
  Each reads the length at +0x10 and buffer at +8 of a `Vec` and walks 0x38-byte elements. The element word at
  +0x18 is a `VecDeque` capacity; its niche value (1 << 63, tested with `neg; jo`) selects the other variant, a
  B-tree map {root +0x20, height +0x28, length +0x30} that is dropped by building an `IntoIter` on the stack and
  calling the registered tree-iterator drop (0x2483990, 0x3938810, 0x5255190). Otherwise the two ring slices of
  0x58-byte inner elements are dropped by a registered slice drop (0x24abca0, 0x452d3a0, 0x57d8de0) and
  capacity * 0x58 bytes are freed. The landing pad drops the remaining elements through 0x23050b0, 0x3d89c10 or
  0x5b16b30.
- Callers (direct): 0x2324580 has 10, among them 0x23af940 (`BTreeMap::from_iter`), 0x23064a0 and the
  precompile windows 0x2799cd8 / 0x27d3f57 / 0x27fbb38 region; 0x3da5080 has 5; 0x5b4f8c0 has 6. All are in
  registered foundation windows.
- The 0x58-byte inner element (from the registered slice drop 0x24abca0): a `bytes::Bytes` at +0 (vtable
  slot +0x20 drops it), a word at +0x20, and an explicitly tagged value at +0x28 whose tag-0 variant holds a
  `Bytes` at +0x38.

Implementation and comparison
-----------------------------

The probe defines `Small<K, V> = Deque(VecDeque<(K, V)>) | Map(BTreeMap<K, V>)`, nested as
`([u8; 20], Small<Bytes, (u64, Out)>)`, with a stand-in `Bytes` of the bytes crate's representation (no crate
source used). `tools/packet.py --check` (run by verify.py):

    check: 3 functions, 1212 bytes, 1104 raw-equal, 0 differences outside 30 relocation fields
    operands: {'equal': 18, 'registered': 12} ; controls: 69 one-bit changes and 3 one-byte shifts rejected

The 18 `equal` fields are `_rjem_sdallocx`, `panic_in_cleanup`, `_Unwind_Resume` and the landing-pad element
drop, whose probe body equals the node's. The 12 `registered` fields are the tree-iterator and inner slice drops,
registered by RE-002-node115-l1map-nested-drops and its copies; the probe's own copies of those callees are not
claimed equal.

Two build facts were needed, found by trying builds (recorded, not proof of the node's crate graph):

- `eat`/`eat2` consume the inner B-tree map elsewhere, which keeps `drop_in_place::<btree_map::IntoIter<..>>`
  out of line. Then `<BTreeMap as Drop>::drop` inlines into the element drop and the stack `IntoIter` appears, as
  in the node. Without them the element drop calls `<BTreeMap as Drop>::drop` (308 instead of 388 bytes).
- The inner value must be an explicitly tagged enum (`Out::Err([u64; 5])` covers the `Bytes` niche); with a
  niche-encoded variant the inner pair is 0x50 bytes, not 0x58.

Independent cross-check, [crosscheck.py](crosscheck.py) on the build output: the probe's outer-pair slice drop
`drop_in_place::<[([u8; 20], V1)]>` (16 units) equals 0x24af750 and its copies 0x4530ce0 and 0x57dcb00 (388 B)
with 0 byte differences outside relocation fields. Those windows are registered by RE-009-i3910-archive-cleanup
("ReadPrecompileCalls outer pair slice drop"); this packet does not change them.

Not reproduced: the 0x2344d70 family (0x2344d70, 0x2347330, 0x234f6c0, 0x2364270, 0x2365570, 0x2368630; 6 x 1,133
B). verify.py shows they are equal outside call/GOT displacements, allocate len * 0x38 bytes, and call the outer
slice drop (0x24af750 or 0x24ae4a0) and a Vec drop in the landing pad. 0x2344d70 is called only by 0x23af940
(`BTreeMap::from_iter`). The probe's `Vec<T>::from_iter(vec_deque::IntoIter<T>)` comes out as 856 bytes with
1 unit (second copy loop unrolled by 4 as in the node, but the `IntoIter` drop called out of line) or 628 bytes with
16 units (the `IntoIter` drop inlined as in the node, but no unrolled loop). The node has both. Moving the code into
modules, the upstream rlib, 16 units for the rlib, or 256 units for the final crate did not change either form.

Reproduce
---------

    bash research/work-items/RE-002-node115-deque-pair-vec-drop/build.sh OUT
    python3 -B research/work-items/RE-002-node115-deque-pair-vec-drop/tools/packet.py research/work-items/RE-002-node115-deque-pair-vec-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-deque-pair-vec-drop/crosscheck.py OUT/objects
    python3 -B research/work-items/RE-002-node115-deque-pair-vec-drop/verify.py

rustc 1.95.0, opt-level 3, overflow checks, v0 symbol names; `probe/dep.rs` (the jemalloc-ABI global allocator of
RE-002-node115-alloc-partials) is an rlib with 1 codegen unit, `probe/main.rs` is linked with ThinLTO for 1 and 16
units. Tools are copied from RE-002-node115-alloc-partials. Nothing is downloaded. Raw output: [offline.log](offline.log).

Results and limitations
-----------------------

3 windows, 1,212 bytes, new (rust-alloc, foundation). No gate change; total_function_windows unchanged.
Unknown: the real key and value types (only layouts are established) and the build context that gives the
0x2344d70 from_iter both its unrolled loop and an inlined `IntoIter` drop.
Next question: which inlining or pass order produces the 1,133-byte from_iter; try the real caller shape (the
hybrid map's conversion method, generic over K and V, instantiated six times in one codegen unit).
