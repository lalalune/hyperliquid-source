# RE-002 · node 115 · rayon bridge_producer_consumer::helper for a slice for_each (unmatched same-extent candidate)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.
Owner (RE-001 owners.tsv): crate:rayon, reached from the exchange function 0x2bdf8f0. Issue #11389 (vendored-crates p12).

## Superseded (2026-12-25)

`RE-002-i11389-rayon-for-each-helpers` rebuilds both functions equal to the node and replaces the two windows. Two inferences below were wrong: the
node iterates by mutable reference (panic location `rayon/src/slice/mod.rs:984`, `IterMutProducer`), and the nested pass is a `flat_map`, not a
`for_each` inside a `for_each`. The observations and the negative result are unchanged. `build.py --register` must not be run again.

## Observations

- 0x29f8f40 and 0x29fb4b0 are complete 423-byte .text FDEs with the same bytes apart from call destinations.
  Sequential branch: a loop over 0x120-byte items calling 0x2425d20 (rdi = address of a slot holding the 8-byte
  consumer, rsi = item). Split branch: worker lookup 0x5bbd780 (registered), global_registry, then the inlined
  in_worker fast path (TLS WORKER_THREAD_STATE, registry id compare at +0x110), join closure 0x2954de0 / 0x29582e0
  with injected = false, cold path 0x295ae00 / 0x295c3b0 and cross path 0x295e9f0 / 0x295ed70 (registered).
- probe/ (MIT, independently written): a parallel for_each over a slice of 0x200-byte Outer elements whose closure
  runs a parallel for_each over a Vec of repr(C) 0x120-byte Items held in each element (rayon 1.10.0,
  rayon-core 1.12.1, jemalloc, thin LTO, overflow checks, codegen-units 2). build.py --build gives a 423-byte
  inner helper.
- build.py --register compares it with both node copies: 423 bytes each, 47 relocation bytes (11 fields),
  353 of 376 non-relocation bytes equal, 354 raw-equal; NOT relocation-qualified. Registered as two
  unmatched same-extent candidate windows (846 bytes, 708 raw-equal) in research/byte-windows/deps-p12-rayon-slice-helper.json.
- build.py --diff: every differing instruction is a stack-slot offset (the instruction sequence is the same).
  Node frame: mid and the fold-path consumer slot share rsp+8, len rsp+0x10, splitter rsp+0x18/0x20, join
  context rsp+0x28..0x80. Build: len rsp+8, mid rsp+0x10, consumer slot and join context share rsp+0x18..0x70,
  splitter rsp+0x70/0x78. The other two listed bytes (+0x127/+0x128) are the TLS IE->LE opcode rewrite, which
  compare() accepts as the linker relaxation.
- Negative controls (--units-control): codegen-units 4 gives 421 bytes (no xor edx,edx before the join call),
  codegen-units 8 gives 342 bytes (fold out of line).

## Inference and limits

- The helper is rayon's own generic code; the shape (item stride, consumer width, injected argument kept) fits the
  probe. Item, Outer and the closure body are layout stand-ins; the closure body 0x2425d20 and the outer helper
  0x29f89a0 (531 B, which inlines the inner bridge callback; the probe's outer helper does not) are not reproduced.
- The remaining difference is a stack-coloring decision: in the build the fold-path consumer slot is merged
  with the join-context slot, in the node with mid. Lifetime markers of the join context, which depend on how the
  join_context / in_worker chain reached the helper's codegen unit, are the likely cause. Unknown: the source
  arrangement that reproduces it.
- These windows are comparisons, not matches, and are not counted as relocation-qualified.

## Reproduce

    python3 -B research/work-items/RE-002-i11389-p12-rayon-slice-helper/build.py --build
    python3 -B research/work-items/RE-002-i11389-p12-rayon-slice-helper/build.py --match
    python3 -B research/work-items/RE-002-i11389-p12-rayon-slice-helper/build.py --diff
