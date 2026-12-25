# RE-002 #11390 · Unwind guard drops of [Half; 2] and [WideHalf; 2] array builds (6 FDEs, 840 B)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Rust-core part lists p04/p08. Nothing is executed: the probe is only compiled.

## Observations (binary)

- 0x50eeea0..0x50eef2c, 0x29e3a80..0x29e3b0c and 0x2778020..0x27780ac (140 B each, complete .eh_frame FDEs, shape
  612217454c) are equal apart from rip-relative displacements. Their only callee is jemalloc sdallocx through GOT
  0x64df4a0 (twice). None of the six windows in this packet was registered on origin/main 539f11be19.
- Each gets (element pointer, count) in (rdi, rsi), returns when the count is 0 and otherwise drops one element: no
  loop. Drop order: an optional Vec of 32-byte items (cap +0xb8, ptr +0xc0; cap 0 or i64::MIN frees nothing), then,
  unless the u32 at +0x30 is 2, a second optional Vec of 32-byte items (cap +0x58, ptr +0x60).
- 0x50eeea0 is called only from the landing pad at 0x4fcef30+0x23b and 0x29e3a80 only from 0x294b130+0x23b. Both callers
  (602 B, shape 63ddff3f6e, not compared here) fold a slice of 0x278-byte rows into a Vec of 0x278-byte rows. For each
  row they call a closure (0x50a8630 or 0x296d3c0) twice into a 0x120-byte temporary, with r14 = 0 before the first call
  and 1 before the second, and on unwind they pass (array, r14) to the guard drop. 0x2778020 is called from 0x276dfa3 and
  0x276dfd2.
- 0x50ef0b0..0x50ef13c, 0x29e5650..0x29e56dc and 0x3cf4c10..0x3cf4c9c (140 B each, shape 854a0d4978) are the same
  function with every field 8 bytes later (cap +0xc0, ptr +0xc8; tag +0x38; cap +0x60, ptr +0x68). 0x50ef0b0 is called
  from 0x4fce478 and 0x4fceb70+0x23b, 0x29e5650 from 0x294b8a8, 0x294ba70+0x23b and 0x29ae8a9, 0x3cf4c10 from 0x3c0da4d.
  The callers 0x4fceb70 and 0x294ba70 (602 B, shape 0a2e8a3c47, not compared here) fold 0x288-byte rows and copy
  0x128-byte temporaries.

## Inference

The targets are `core::ptr::drop_in_place::<core::array::Guard<Half>>` (0x120-byte elements) and `Guard<WideHalf>`
(0x128-byte elements, 8 more header bytes) for two-element arrays built element by element
(for example by `array::from_fn`). LLVM narrowed the initialised count to 0..=1, so the slice loop became one test.
`Half` is a layout stand-in: only the fields that are dropped are seen. Its two Vec-bearing fields match the 0x120-byte
half of the stand-in row in [RE-002-node115-p08-order-row-box-drop](../RE-002-node115-p08-order-row-box-drop/), with
the array element starting 0x30 bytes earlier. The owning component is not established from the callers (no
first-party strings near them), so the windows are tagged `foundation` with dependency `rust-core`.

## Result

[src/bin/half_guard_drop.rs](src/bin/half_guard_drop.rs) builds `[Half; 2]` and `[WideHalf; 2]` with `std::array::from_fn`. Built with
Rust 1.95.0, ThinLTO, 16 codegen units, overflow checks and jemalloc 0.6.0 (default LLVM inline threshold), each Guard drop
equals its three targets outside its 2 relocation fields, and both operands resolve to the sdallocx GOT slot
([records.json](records.json), [offline.log](offline.log)). `rebuild.py --discover` over all unregistered FDEs found
exactly these six windows (840 B). rebuild.py lowers the size floor of the shared scan from 150 to 128 bytes, because
the guard drop is 140 bytes.

Limitations: Half and WideHalf are layout stand-ins (field types inferred from destruction only). The probe functions other than the
guard drop are not compared. Relocation fields are checked by operand resolution against #115, not by linking. No
negative controls were run.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p08-half-guard-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B $p/rebuild.py
python3 -B $p/rebuild.py --build "$TMPDIR/hg"
python3 -B $p/register.py
```

The first command checks the files, the second compares the stored bodies with the node, the third compiles afresh
(cached crates, offline) and the last checks the shard and digests.
