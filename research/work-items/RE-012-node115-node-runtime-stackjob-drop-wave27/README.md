RE-012 node 115 node-runtime rayon StackJob drop glue (in_worker_cross, OptStrVec72 result), wave 27
====================================================================================================

Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the captured binary is read as data.

**Result:** one compiled body equals the complete node 115 FDE 0x5a55700..0x5a557ba (186 bytes) outside its four-byte
relocation fields: 170 bytes lie outside those fields and none differ. The three external destinations pair one-to-one
with those of the model and the LSDA call-site tables are equal (offline.log). The body is equal at 3, 4, 5, 6, 8 and 16
codegen units; at 1 and 2 units the model is 155 bytes (the unwind-path Box deallocation stays out of line). The
recorded build uses 16 units.

| address | bytes | role | model function | component |
| --- | ---: | --- | --- | --- |
| 0x5a55700 | 186 | drop glue of the StackJob of Registry::in_worker_cross: drops its JobResult<OptStrVec72> | core::ptr::drop_in_place::<StackJob<SpinLatch, ..., Leaf72>> | node-runtime (dependency vendored-crates) |

Observations (from the target bytes)
------------------------------------
- Word 0 selects the JobResult variant: values above 0x8000000000000004 give word0 - 0x8000000000000005 (0 None,
  2 Panic), any other value is Ok, so the result type uses five niche values of a String capacity.
- Ok tail-calls 0x5a50710 (registered by RE-012 wave 7 as drop_in_place::<OptStrVec72>).
- Panic: Box<dyn Any + Send> at +8 (data) and +0x10 (vtable): optional vtable drop, then sdallocx with the
  size/align flags; the same deallocation is inlined again on the unwind path of the vtable call.
- Only caller: 0x59e8950 in 0x59e8790, registered as rayon_core 1.12.1 Registry::in_worker_cross.

Model (model/, Rust 1.95.0, release, thin LTO, overflow checks, 16 codegen units, jemalloc, rayon-core 1.12.1)
--------------------------------------------------------------------------------------------------------------
- run(&ThreadPool) -> Leaf72 calls pool.install(make), which instantiates in_worker_cross and its StackJob drop glue
  in the model crate as in the node.
- Leaf72 wraps an O72 stand-in (String plus six words, five unit variants) in ManuallyDrop, with a Drop impl that
  calls a private inline(never) function. This keeps the OptStrVec72 drop opaque; the stand-in pairs with 0x5a50710.
- Source fact that changes the bytes: the drop glue must come from the real rayon StackJob. A hand-written copy of
  JobResult dropped on its own kept the Box deallocation of the unwind path out of line (observed while building the
  model, as in the parked attempt of an earlier run; that variant is not part of this packet).

Inferences and unknowns
-----------------------
- The closure passed to install is modelled as a fn item with no captures; the node closure is unknown but needs no
  drop here.
- Component node-runtime by the result type; the code is drop glue of a rayon type, so the window carries the
  vendored-crates dependency tag as wave 22 does.

Reproduce
---------
    python3 -B verify.py --check                     (re-derive records.json from bodies.bin and the target)
    python3 -B verify.py --build /path/dir --check   (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey  (all eight unit counts)
