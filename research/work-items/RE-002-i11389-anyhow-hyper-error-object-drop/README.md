RE-002 node 115: anyhow object_drop::<hyper::Error> at 0x16bf930 (issue 11389)
=============================================================================

- Component `foundation`, dependency `vendored-crates`: upstream anyhow 1.0.86 instantiated for hyper's
  `Error`; not first-party credit.
- Target `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
  read as data, never executed.

How the owner was found
- 0x16bf930 is slot 0 (object_drop) of the anyhow ErrorVTable at 0x640a500 (see
  `RE-002-i11389-anyhow-no-backtrace-slots`). Its unwind path calls 0x16b8e10, registered as
  `drop_in_place<hyper::error::Error>`; the inlined normal path frees a 0x18-byte box holding an
  `Option<Box<dyn Error>>` (hyper `ErrorImpl`) and the 0x40-byte `ErrorImpl<E>`.

Observations (`offline.log`)
- `probe/` converts a `hyper::Error` into `anyhow::Error`, with `tikv-jemallocator` 0.6.0 as global allocator.
  Built with Rust 1.95.0, ThinLTO, 16 codegen units. With hyper 0.14.29 the drop glue is 208 B and object_drop
  never reaches 248 B (cg 2-32 swept); with hyper 0.14.16 (the base of the node's hyper fork, whose patch does
  not touch `error.rs`) object_drop is 248 B at cg 8/12/16/32 and `drop_in_place<hyper::Error>` is 179 B.
- `object_drop` (248 B) equals 0x16bf930 in every byte outside its 9 relocation fields; the FDE has the same size.
  The relocations resolve to the LazyLock drop 0x1715440, `_rjem_sdallocx` through GOT 0x64df4a0,
  `drop_in_place<hyper::Error>` 0x16b8e10, `_Unwind_Resume` through PLT 0x63f0a50 and `panic_in_cleanup`
  through GOT 0x64df4c0.
- `drop_in_place<hyper::Error>` (179 B) also equals 0x16b8e10 outside relocations. That window was already
  registered and is not credited here.

Registered: 1 byte window, 248 B, relocation-qualified (0 raw-equal bytes, because the relocation fields differ),
id `node115-i11389-anyhow-hyper-objdrop-16bf930`.

Reproduce: `python3 match.py` (reads files only). `python3 extract.py OUT` rebuilds the probe (needs the crates in the
cargo registry cache) and rewrites `bodies.bin` and `probe.json`.

Unknowns: the other slots of 0x640a500 (0x16d44c0, 0x16d4540, 0x16d45c0) keep their earlier labels, which do not
name hyper::Error; whether this ErrorVTable's E is the fork's or upstream's hyper::Error cannot be told apart, since both share 0.14.16 `error.rs`.
