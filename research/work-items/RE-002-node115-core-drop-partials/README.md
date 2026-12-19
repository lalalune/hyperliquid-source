RE-002 · node #115 partial drop-glue windows rebuilt: rayon closure pair, two ArcInner<Vec<T>>, Result<Vec<T>, Box<E>>
===================================================================================================================

- Component ID: rust-core and rust-alloc dependency code (issue 11390, part of 3929); owners per window below.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  The captured binary is never executed.
- Claim status: observation for the byte comparisons and the target facts; inference for the owners and the
  stand-in types. Partial for #11390: no gate change.
- Scope: four complete `.text` FDEs that were registered only as partial "unmatched same-extent candidate"
  windows. The packet excludes 0x4c2b990, see below.

What this packet shows
----------------------

Four FDEs (444 bytes) equal the compiled `core::ptr::drop_in_place` of the probe types in
[probe/main.rs](probe/main.rs) outside 14 relocation fields. 390 bytes are raw-equal. 10 fields are equal
(`_rjem_sdallocx`, `_Unwind_Resume`, `panic_in_cleanup`) and 4 are stand-ins, each of which is the address it
names. The prior rows are kept in records.json under `replaces`. Each prior body still differs outside the new
relocation fields.

| FDE | Bytes | Probe type | Prior candidate and difference | Owner (new) |
| --- | ---: | --- | --- | --- |
| 0x29e8e80 | 64 | `repr(C)` pair of 16-byte stand-ins at +0x18 and +0x50, dropped by `n115_29e7ff0` | std mpmc `Counter<zero::Channel>` drop, Wakers at +8/+0x38 | abci, vendored-crates (was foundation, rust-std) |
| 0x29e7670 | 125 | `ArcInner<Vec<Row30>>`, 0x30-byte row, byte buffer at +0 | `Vec<String>`, stride 0x18 | foundation, rust-alloc |
| 0x29e8ff0 | 121 | `ArcInner<Vec<Row40>>`, 0x40-byte row, byte buffer at +0x10 | `Vec<(u64, String)>`, stride 0x20 | foundation, rust-alloc |
| 0x2ddd5b0 | 134 | `Result<Vec<[u64; 2]>, Box<ErrorImpl>>`, 0x28-byte error | `Vec<H256>`, `shl 5` instead of `shl 4` | foundation, rust-core |

Target observations, re-derived by [verify.py](verify.py):

- 0x29e8e80 calls 0x29e7ff0 on `rdi+0x18`, then tail-jumps to it on `rdi+0x50`. Its landing pad drops the second
  value and resumes. 0x29e7ff0 (registered as abci/rayon `DrainProducer::drop`) starts by storing the
  dangling pointer 8 and length 0 into its argument, which is `mem::take` of the producer slice. The only direct
  callers are inside the registered rayon `StackJob::execute` windows 0x2a10380 and 0x2a17160. Inference: this
  is the drop of a rayon join closure that owns two `DrainProducer`s. It is not std code, so its rust-std tag was
  wrong.
- 0x29e7670 and 0x29e8ff0 read the Vec at ArcInner+0x10 (cap, ptr, len). For each row they free the byte buffer
  whose capacity is at +0 or +0x10, with strides 0x30 and 0x40, then free `cap * 0x30` or `cap << 6`.
- 0x2ddd5b0 takes two words (an LLVM-promoted pointer argument). `neg`/`jo` selects `Err` when the first word is
  `i64::MIN`. `Ok` frees `cap << 4`. `Err` reads the boxed error: tag 0 frees a `Box<str>` at +8/+0x10, tag 1
  calls 0x2df7230 (registered `drop_in_place<std::io::Error>`), and the box is freed with size 0x28. This is
  the serde_json `ErrorImpl` shape, but the crate is not established here.

Probe inferences
----------------

- Stand-in drops pass their own address to an external function. This makes them take a pointer and lets them
  unwind like the node callees. Without it, LLVM promotes the argument to a value and drops the landing pad.
- The node calls `drop_in_place::<Result<..>>` with its pointer argument promoted. The probe gets that when the
  function has several direct callers and its address is never taken (`sink2`).
- 0x29e8e80, 0x29e7670 and 0x29e8ff0 are reproduced by any layout with the same offsets, strides and owned
  fields. The real row and closure types are not known.
- Not included: 0x4c2b990 (transport packet RE-012-i3911-writer-iterator-cleanup). An enum with two dataless
  variants in the capacity niche of a byte buffer at +8 compiles to a `test`/`js` sign test in this probe. The
  node compares with `0x8000000000000001` and `jg`, and passes the +0x20 field by pointer. Those two code
  choices are not reproduced yet.

Reproduce
---------

    bash research/work-items/RE-002-node115-core-drop-partials/build.sh OUT
    python3 -B research/work-items/RE-002-node115-core-drop-partials/tools/packet.py research/work-items/RE-002-node115-core-drop-partials --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-core-drop-partials/verify.py

The build, tools and flags are those of [RE-002-node115-core-debug-partials](../RE-002-node115-core-debug-partials/README.md):
rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, v0 symbol names, 1 and 16 codegen units. Nothing is
downloaded. The probe uses only std and declares the jemalloc ABI entry points the node links.
[offline.log](offline.log) has the raw output.
