# RE-001 #3906 — Locating a reader result after the error test

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Both complete FDEs release the same 40-byte error at +0 with an
inner IO call to 0x3f38b20, but their success layouts differ.

* 0x3f2e150 (172/194 raw) receives rsp+256 twice from each of
  0x3f4e580 and 0x3f54f90. Their 17 direct calls differ only at
  position six. The full word at +8 selects error for 3. Otherwise
  CMP EAX,2 then SETE and SHL EBX,3 shift both capacity loads from
  +56/+96 to +64/+104 when the low 32 bits equal 2. Strides are 8
  and 32. The latter capacity admits the high-bit absent sentinel.
  Using usize indexing instead folds the shift into scaled addressing
  and produces a 191-byte body.
* 0x3f2f1c0 (131/166 raw) receives rsp+336 twice from 0x3f64390.
  The sentinel at +176 selects error. On success 0x3f418a0 takes
  the base and 0x3f403b0 takes base+176 on normal and unwind exits.
  The caller independently invokes these three and two times.
  The LSDA at 0x3137f4 covers the second drop during unwind and
  directs a further exception to the panic call via 0x64df4c0
  (relative target 0x1680cab).

The layouts model observed accesses only. Original types and total
size of the second payload remain unknown. No callee credit. Static
replay verifies all 16 compiler destinations, 303/360 raw, 296/296
outside fields and one mutation per byte. No captured code runs.

From the root with Capstone 5.0.7, the pinned index and Rust 1.95.0
targeting x86_64-unknown-linux-gnu (opt 3, two codegen units,
ThinLTO and inline threshold 225), run

    python3 research/work-items/RE-001-i3906-reader-success-layout/verify.py
    python3 -m unittest discover -s tests -p test_reader_success_layout_115.py
