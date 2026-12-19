# RE-012 node 115 node-runtime drop glue, wave 20

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 1 compiled body equals 1 complete node 115 FDE, 425 bytes, outside its four-byte relocation fields.
377 bytes are outside those fields and none differ. The external destinations pair one-to-one with those of the
model, and the LSDA call-site tables are equal.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x5a59fb0 | 425 | lock-guarded peer status state: four hash sets, a name, an optional last error and an optional record writer | std::sync::RwLock\<S425> | 16 | node-runtime, rust-core |

The window carries the rust-core dependency tag, because the code is core::ptr::drop_in_place glue that the compiler
generates. It is compared bytes, not first-party credit.

## Method

The model directory is the wave 19 model crate with one more module, g5. Its types were inferred from the node 115
disassembly, then compiled with Rust 1.95.0, release, thin LTO and overflow checks. No byte of the body comes from the
target: verify.py copies the compiled body into bodies.bin with its relocation fields set to zero, and compares the
rest with node 115. offline.log ends with a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that lists the counts at which
the body differs. Modules g1 and g3 are the wave 19 types; they stay in the model unchanged and are not listed here.

What the node 115 body shows, and how the model reproduces it:

- The glue drops, in this order, hash tables of Copy elements at +0x128 (40-byte elements) and +0x170 (32-byte),
  a String at +0x10, an Option whose String niche sits at +0x28 together with a thin error pointer at +0x60 (dropped
  through the first slot of its vtable, as anyhow::Error is), a table of 17-byte elements at +0x1a0, an optional record
  writer at +0x78 (drop 0x5a4d200) and a table of 32-byte elements at +0x1d0. Drop order is declaration order, so S425
  declares the fields in that order and rustc places them.
- The first field sits at +0x10, not 0: the function is the glue of std::sync::RwLock\<S425>, whose lock word and
  poison flag take the first 16 bytes.
- The 24 bytes between the first two tables are a Copy field with a pointer niche, model (&'static str, u64). In scratch
  builds (not committed) a plain [u64; 3] in the same declaration slot moved to the end of the struct; the inference
  is that rustc orders same-alignment fields by niche size, so the field needs a niche to stay between the tables.
- The last-error record is 80 bytes: a String, four words, the optional error at +0x38 and two more words.
- The writer is the opaque WriterX stand-in of wave 18 (a ManuallyDrop String first, so Option uses its niche, and
  a Drop that may panic); its node 115 drop 0x5a4d200 is paired by position. In the cleanup path the 17-byte table is
  dropped by the out-of-line hashbrown RawTable drop 0x4ecfb10, as in the model.

## What this does not show

- Type and field names are descriptive. Hash-set element types are plain arrays of the right size; whether node 115
  uses sets or maps with Copy values is not decided by the drop code.
- The record writer and the error payload are stand-ins paired by position.

## Ownership

- Callers 0x5a62220 (child peers status task, node/src/gossip_rpc.rs), 0x5a5e290 (node-runtime by RE-001), the vtable
  drop slot 0x5a5c3f0 and the Arc drop_slow 0x5a8e750.

## Reproduce

    python3 -B verify.py --check                      (committed body against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
