# RE-008 / #3926 · Node #115 Clone for a six-variant enum over BTreeMap or VecDeque (0x5b5b7e0, 258 B)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run, and the harness binary is built but never run.

## Observations (verify.py output in offline.log)

- 0x5b5b7e0..0x5b5b8e2 is one complete .eh_frame FDE (258 B) with one direct caller, 0x5b5a705.
  The FDE residual ledger attributes it to consensus by neighbour inference; it sits in the
  0x5b5b..0x5b5c Clone cluster next to the registered consensus window 0x5b5c100
  (RE-008-node115-string-pair-clone).
- Owner correction (2026-12-23): the caller site 0x5b5a705 lies in FDE 0x5b5a120..0x5b5b358, now registered as
  <vote_global::VoteGlobalAction as core::clone::Clone>::clone (action-wire, RE-005-i3912-action-clone). This window is
  therefore registered to action-wire, like its neighbours 0x5b5b5f0 and 0x5b5c100 (8c3fd975a9).
- The body switches on a niche tag in word 0 through a six-entry jump table at 0x93e174.
  Tags 0x8000000000000001, ..2 and ..6 copy all 32 bytes, ..4 and ..5 write only the tag, and
  any other first word takes the payload arm. In that arm, first word 0x8000000000000000 clones
  a BTreeMap (length at +0x18 == 0 gives an empty map, otherwise the root at +8 is unwrapped and
  0x5218500 clone_subtree is called with root and height); any other first word calls 0x58323c0
  on the 32-byte value.
- The cargo harness (rustc 1.95.0, release, lto = thin, codegen-units = 1, overflow-checks)
  emits a 258-byte function with the same 238 non-relocation bytes. Two builds give the same
  body and relocations. Flipping any single bit fails unless it falls in one of the 5
  relocation fields (20 bytes).
- Every relocation field is decoded on both sides and must mean the same thing:
  - +42 lea of the jump table: the 6 #115 entries resolve to function offsets
    [55, 55, 83, 77, 131, 55], equal to the harness table entries;
  - +122 call 0x5218500, a complete FDE registered as node115-coll-w12-5218500
    (BTreeMap::clone::clone_subtree, rust-alloc); the harness calls clone_subtree;
  - +158 call 0x58323c0, a complete FDE registered as node115-rsc-58323c0
    (VecDeque as Clone, rust-alloc); the harness calls VecDeque::clone;
  - +248 lea of the panic Location 0x64a3eb8 = /rustc/59807616.../library/alloc/src/collections/btree/map.rs:306:46;
    the harness Location names the same file, line and column (via local rust-src);
  - +254 call through GOT 0x64df830, RELATIVE to 0x1680c10, registered as node115-std-1680c10
    (core::option::unwrap_failed); the harness calls core::option::unwrap_failed through its GOT.

## Result

1 new window (now action-wire, see Observations), 258 bytes, relocation-qualified (238/238 non-relocation bytes equal).
No target bytes are written into the archived body: bodies.bin is the harness body with the
five relocation fields zeroed, and section-relative addends (host layout) are recorded as 0.
The overlap scan (tools/byte_window_overlaps.py) printed nothing after registration.

## Model and inferences (not proven by bytes)

- The source shape is derive(Clone) on an inner enum Inner { Map(BTreeMap<K, V>),
  Deque(VecDeque<T>) } and an arm-by-arm Clone of an outer six-variant enum whose variant 2
  holds Inner (harness/app/src/main.rs). A hand-written match on Inner gives a 274-byte body
  with a different result assembly; derive(Clone) on Inner gives the 258-byte body (variants.py output in offline.log). The
  inner variant order (Map first or Deque first) does not change the body.
- The Copy payloads of outer variants 0, 1 and 5 are unknown: u8, u64, (u64, u64), [u8; 20]
  and [u64; 3] all give the same 258 bytes. Variants 3 and 4 carry no data.
- K, V and T are stand-ins (u64, u64 and ([u8; 20], u64)); they only affect which
  monomorphizations the two out-of-line calls reach, whose identity here rests on the
  registered callee windows, not on these types.
- inline(never) on E::clone stands in for the #115 caller keeping it out of line; the three
  extra VecDeque::clone users keep that clone out of line as at 0x58323c0.
- Attribution to consensus follows the residual ledger and the neighbouring consensus Clone
  cluster; no string in this function names the owning type.

## Reproduce

python3 -B research/work-items/RE-008-node115-deque-or-map-enum-clone/verify.py
(needs cargo/rustc 1.95.0 with rust-src and a C compiler; no crates are downloaded)
python3 -B research/work-items/RE-008-node115-deque-or-map-enum-clone/variants.py (the invariance and negative controls)
python3 -B -m unittest tests/test_consensus_deque_or_map_enum_clone_115.py
