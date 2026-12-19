RE-012 node 115 node-runtime drop glue, wave 21
================================================

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 1 compiled body equals 1 complete node 115 FDE, 148 bytes, outside its four-byte relocation fields.
124 bytes are outside those fields and none differ. The external destinations pair one-to-one with those of the
model, and the LSDA call-site tables are equal.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x5a3f2b0 | 148 | async fn future that awaits a 4 KiB inner future while it holds its argument record | g7::f::{{closure}} | 1 | node-runtime, rust-core |

The window carries the rust-core dependency tag, because the code is core::ptr::drop_in_place glue that the compiler
generates for an async fn. It is compared bytes, not first-party credit.

Method
------

The model directory is the wave 20 model crate with its driver modules replaced by one module, g7 (the up crate is
unchanged). Its types were inferred from the node 115 disassembly, then compiled with Rust 1.95.0, release, thin LTO
and overflow checks. No byte of the body comes from the target: verify.py copies the compiled body into bodies.bin
with its relocation fields set to zero, and compares the rest with node 115. offline.log holds a fresh build check
and a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that lists the counts at which the body differs (it is equal at all eight). verify.py differs
from wave 20 in one place: when the model emits the glue more than once under one name (several copies at higher
unit counts), all copies must compile to the same bytes outside relocation fields, and the lowest
address is used.

What the node 115 body shows, and how the model reproduces it:

- The state byte is at +0x10a0. State 0 (unresumed) frees a Vec<u32> whose capacity is at +0x10 and drops a map at
  +0x28 through the out-of-line BTreeMap drop 0x5249e80. State 3 drops the awaited future at +0xa0 (out of line,
  0x5a3c2b0) and then the same record moved to +0x58 (Vec at +0x68, map at +0x80). Other states own nothing.
- If the inner drop unwinds, the cleanup drops the record at +0x58 through the out-of-line glue 0x5a509e0, which is
  registered as Vec32Tail (wave 6). The model's drop_in_place::<S> is also 45 bytes; its bytes are not compared here.
- Model: async fn f(s: S, k: u64, j: [u64; 2]) -> u64 awaits an opaque 4096-byte future (Inner, a Drop that may
  panic) with s and k alive across the await; j is used before it. The 0x18 bytes of Copy arguments put the record's
  local copy at +0x58, and the 8-byte local k puts the awaited future at +0xa0, as in node 115.
- S is repr(C) { a: [u64; 2], v: Vec<u32>, m: BTreeSet<u32> }. Without repr(C), rustc puts the Vec first (it has the
  largest niche) and the body differs only in those offsets (scratch build, not committed). The wave 6 packet needed
  the same repr(C) stand-in for 0x5a509e0. Which real field types put 16 bytes of Copy data before the Vec is open.

What this does not show
-----------------------

- Names and the Copy fields are descriptive stand-ins; the awaited future (0x5a3c2b0, 326 bytes, not matched here)
  and the map are paired by position. BTreeSet<u32> is a layout stand-in for the map that 0x5249e80 drops.
- The async fn's own poll function is not compared.

Ownership
---------

The only caller is 0x5a82670, whose locations name node/src/gossip_config.rs:103 (node-runtime by RE-001).

Reproduce
---------

    python3 -B verify.py --check                      (committed body against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
