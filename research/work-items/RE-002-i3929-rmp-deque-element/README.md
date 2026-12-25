# RE-002 i3929: rmp-serde collect_seq over a VecDeque of 80-byte elements, element writer out of line

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

The 679-byte shape at 0x21fe290 (copies 0x413b940, 0x5281fd0) is `<&mut rmp_serde::Serializer<W, C>>::collect_seq`
with the serializer config bytes at +8..+0xc (writer `&mut Vec<u8>`). It splits a ring buffer into its two halves
(head/len/capacity at +0x10/+0x18/+0x00, buffer at +8), walks 0x50-byte elements and calls
`MaybeUnknownLengthCompound::serialize_element` (0x227d090) once per half. In node 115, 0x227d090 has exactly these
two callers (0x21fe3e0, 0x21fe43e). That is `collect_seq(&VecDeque<T>)` with an 80-byte `T`.

## Observations (`offline.log`)

- `harness/s8` serializes, through `rmp_serde::to_vec_named`, structs holding a `VecDeque` of one of six 80-byte
  stand-in element types (`R10`, `(R5, R5)`, `(K8, K24, K16, K32)`, `(u64, R9)`, `(K40, K40)`, `(R2, R8)`), and a
  `Vec` of each struct.
- `verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) with each node 115
  function that has no window yet, or only an automatic copy entry: whole FDE extent equal outside relocations, at
  least 128 fixed bytes, every relocation consistent with the compiled symbol.
- 3 node 115 functions agree, from 1 compiled body: 0x21fe290, 0x413b940, 0x5281fd0 (679 bytes each).
- A second build and a build of the packet copied below another root reproduce 3 of 3 records. The same harness
  built with one codegen unit reproduces 0 of 3.
- `--register` adds 3 windows (2,037 bytes; 1,940 raw-equal, the rest in relocation fields) to
  `research/byte-windows/dep-vendored-crates-06.json`. None was registered before; no copy entry was replaced;
  `overlaps.py` prints nothing.

## Limits

- The element type is a layout stand-in. In node 115 the element writer 0x227d090 calls the functions registered as EthEventId serializers
  (0x291fe30, 0x291f850), so the element likely holds an EthEventId; its fields are not recovered
  here, and 0x227d090 is not credited.
- Which of the six stand-ins produced the matching body is not recorded; equal code at several addresses is not
  proof of separate source instances.
- Only code of published crates is credited, under `dependency` vendored-crates (`rmp-serde`), component foundation.

## Reproduce

    python3 research/work-items/RE-002-i3929-rmp-deque-element/verify.py             # replay, no compiler
    python3 research/work-items/RE-002-i3929-rmp-deque-element/verify.py --build DIR # rebuild and compare
    python3 tests/test_i3929_rmp_deque_element_115.py
