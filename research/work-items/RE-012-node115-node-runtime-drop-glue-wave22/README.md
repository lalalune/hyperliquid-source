RE-012 node 115 node-runtime drop glue, wave 22
================================================

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 1 compiled body equals 1 complete node 115 FDE, 435 bytes, outside its four-byte relocation fields.
387 bytes are outside those fields and none differ. The external destinations pair one-to-one with those of the
model, and the LSDA call-site tables are equal.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x4f35f30 | 435 | rayon join job whose closure owns a vector of input vectors; result an optional record with a String and a shared handle | StackJob<SpinLatch, call_b<Option<R>, ..>, Option<R>> | 6 | abci, vendored-crates |

The window carries the vendored-crates dependency tag: the code is core::ptr::drop_in_place glue of a rayon-core
StackJob. It is compared bytes, not first-party credit. It was on the node-runtime part list by address only; the
owner evidence below points to abci, so it is registered under abci.

Method
------

The model directory is the wave 21 model crate with its driver module replaced by one module, g8 (the up crate is
unchanged). Its types were inferred from the node 115 disassembly, then compiled with Rust 1.95.0, release, thin LTO
and overflow checks, rayon 1.10.0 and rayon-core 1.12.1. No byte of the body comes from the target: verify.py (the
wave 21 script) copies the compiled body into bodies.bin with its relocation fields set to zero, and compares the
rest with node 115. offline.log holds a fresh build check and a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that lists
the counts at which the body differs.

What the node 115 body shows, and how the model reproduces it:

- The closure (Option niche: the capacity word at +0x08 equal to i64::MIN means taken) owns a Vec of 24-byte
  elements at +0x08; each element is dropped by the out-of-line glue 0x5b0c670, then the buffer is freed. If an
  element drop unwinds, the rest are dropped, the buffer is freed and the job result is dropped through 0x4f2f730.
  Model: rayon::join(|| work(v), || work(w)) where each closure owns a J holding Vec<Vec<Y>>, Y an opaque type
  with a Drop that may panic.
- The job result at +0x60 uses the String capacity niche: i64::MIN is Ok(None), i64::MIN+1 JobResult::None,
  i64::MIN+3 Panic (Box<dyn Any + Send> at +0x68, dropped through its vtable and freed inline). Ok(Some) drops the
  Arc at +0x80 (drop_slow through a GOT slot) and then frees the String at +0x60. Model R { x: NonZeroU64, a:
  Arc<ShU>, s: String }: drop order a, s; rustc lays out s first (largest niche), then x and a (equal niches, so
  declaration order), which puts the Arc at +0x20 of R as in node 115.
- Layout stand-in: the closure in node 115 has 8 bytes before the Vec and 64 bytes after it (0x60 in all). The model
  captures J as repr(C) { h: u64, v: Vec<Vec<Y>>, t: [u64; 8] }. Without it (closure capturing the Vec and a
  reference, scratch build, not committed) the body differs only in these offsets and in alignment padding. Which
  real captures give this order is open.

What this does not show
-----------------------

- Names, the Copy captures, the element type (paired by position with 0x5b0c670) and the Arc payload are stand-ins.
- The model body is equal at 3, 4, 5 and 6 codegen units; 1, 2, 8 and 16 give other sizes (offline.log). The
  recorded build uses 6.
- Which function starts the job is not traced beyond its only direct caller 0x4f0d6b0.

Ownership
---------

Each element is dropped by 0x5b0c670, registered as the ABCI batch producer input vector drop. RE-001 lists the
function as an abci lead (callers-first-party).

Reproduce
---------

    python3 -B verify.py --check                      (committed body against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
