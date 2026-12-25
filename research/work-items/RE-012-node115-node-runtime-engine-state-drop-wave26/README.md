RE-012 node 115 node-runtime engine state drop glue, wave 26
============================================================

Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the captured binary is read as data.

**Result:** one compiled body equals the complete node 115 FDE 0x5a50a10..0x5a50c4f (575 bytes) outside its four-byte
relocation fields: 475 bytes lie outside those fields and none differ. The thirteen external destinations pair
one-to-one with those of the model and the LSDA call-site tables are equal (offline.log). The body is equal at all eight
surveyed unit counts (1, 2, 3, 4, 5, 6, 8, 16); the recorded build uses 16 units.

| address | bytes | role | model function | component |
| --- | ---: | --- | --- | --- |
| 0x5a50a10 | 575 | compiler drop glue of a 0xb70-byte engine state | core::ptr::drop_in_place::<S5a50a10> | node-runtime (dependency rust-core) |

Observations (from the target bytes)
------------------------------------
- Drop order and offsets: word +0xb00 passed by value to 0x5a57e10, Arc +0xb08 (slow path GOT 0x5a8c0f0, no LSDA
  call-site entry, so that call cannot unwind), Holder +0x6b0 (0x5a4bb80), byte buffer +0x10/+0x18 (flags 0),
  +0x130 through GOT 0x15516f0 (lock registry removal), +0x158 and +0x400 (0x5a39fb0 twice), an Option whose None is
  1,000,000,000 in the u32 at +0x128 (Some: hashbrown table of 48-byte buckets, align 16, at +0xe0, then 0x5a4d200 on
  +0x30), then the rayon ThreadPool at +0xb48 (terminate count +0x1d0, thread infos +0x200/+0x208 with 0x30-byte
  stride, wake_specific_thread 0x5bc0de0, Arc<Registry> slow path through GOT 0x5bc2520).
- On the unwind path the Option and the pool are dropped out of line (0x5a5b1e0, already registered as the A97 drop;
  0x5a4fe10, drop_in_place::<ThreadPool>).
- The LSDA has four separate terminate (panic_in_cleanup) pads: one for the Holder call in cleanup, one for the
  calls from +0x130 to the Option, one for the pool, one for the Arc<Registry> release. Each terminate pad comes from a
  separately inlined drop glue function, which fixes the nesting used in the model.
- Callers: 0x5a6c848 in 0x5a6bfb0 (references the fast_abci_engine and node_slow_abci_engine literals at 0x4519a0
  and 0x93afb9) and 0x5a8c9fb in the registered Arc slow release 0x5a8c9f0 (allocation 2944 B = 0x10 + 0xb70).

Model (model/, Rust 1.95.0, release, thin LTO, overflow checks, 16 codegen units, jemalloc, rayon-core 1.13.0)
--------------------------------------------------------------------------------------------------------------
- Leaf types follow the stand-ins of RE-002-node115-rust-core-enum-drops (shape 5: Lk, Y3, A97i, X5, Q8) and
  RE-001-node115-p08-small-drops (PA2, H5a4bb80); the leaf drop functions are private inline(never) functions of the
  binary crate (direct calls), the two GOT callees are pub functions of the up crate (calls through the GOT).
- Nesting: S5a50a10 { inner: Inner { t1: T1 { pa, h }, b, f, y1, y2, o, c0, c1, e1 }, pool, e2 }. T1 is the type of
  the registered drop glue 0x5a59a70 (pair at +0x450, Holder at +0). A flat struct gives one shared terminate pad and a
  smaller body; nesting only T1 leaves the pool and the +0x130..Option calls on one pad (both observed while building
  the model; those variants are not part of this packet).
- Source facts that change the bytes: the Arc slow path 0x5a8c0f0 must be nounwind (extern "C" stand-in) while the
  lock registry removal must be able to unwind (Rust ABI); the pair first word has a pointer niche (NonNull), Holder a
  niche smaller than bool (3-variant tag), and e1 a pointer niche, so that rustc field sorting gives the target offsets.

Inferences and unknowns
-----------------------
- All leaf payloads, e1, e2, c0 and c1 are stand-ins with the observed sizes; only their placement is checked. The real
  type names are unknown. The pair first word is a Box-like pointer passed by value to its drop (argument promotion).
- Component node-runtime by the callers above; the code is compiler drop glue, so the window carries the rust-core
  dependency tag as the other drop glue waves do.

Reproduce
---------
    python3 -B verify.py --check                     (re-derive records.json from bodies.bin and the target)
    python3 -B verify.py --build /path/dir --check   (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey  (all eight unit counts)
