# RE-002 #11390 · Drop glue of a boxed order-book row (0x5948250, 0x242ab30)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Rust-core part list p08 (0x5948250); 0x242ab30 is on the p03 list and is the same type.
Nothing is executed: the probe is only compiled.

## Observations (binary)

- 0x5948250..0x5948313 (195 B) and 0x242ab30..0x242ac18 (232 B) are complete .eh_frame FDEs that free, in this order,
  a byte buffer at +0x278 (skipped when the word is i64::MIN + 0x1b; the constant is built as `movabs i64::MIN+2; or 0x19`),
  then, unless the u32 at +0 is 2, [u8; 32] buffers at +0xb8, +0x58 (unless +0x30 is 2), +0x1d8 and +0x178 (unless +0x150
  is 2). All frees go through the jemalloc sdallocx GOT slot 0x64df4a0.
- 0x5948250 tests each buffer capacity once (`test; jle`); 0x242ab30 compares it with i64::MIN first (`cmp; je; test; je`).
- Callers: 0x5948250 from 0x5903073, 0x5905b0c (in 0x5901dd0) and 0x590add3, 0x590d86c (in 0x5909b30); 0x242ab30 from
  0x23ed08e, 0x23f07ff (in 0x23ebea0). Each caller frees a 0x2a8-byte box right after. All three callers reference the
  order-book string `assertion failed: reduce_only` (0x937ff2, 0x5ed6b6), so the code is order-book code (component
  orderbook, dependency rust-core: the glue itself is core::ptr::drop_in_place).

## Inference

The value is a 0x2a8-byte struct: an optional 632-byte row (two 288-byte halves at +0x30 and +0x150, each with an
optional [u8; 32] buffer and an optional two-variant record holding another one), plus an optional niche-encoded enum
holding a String at +0x278 whose String variant is the third of 27. That leaves niche slot i64::MIN + 2 unused, which
fits the `movabs MIN+2; or 0x19` constant. Field names and real types are unknown; the probe types are layout
stand-ins chosen so rustc gives the same layout and drop order. The 632-byte row with 288-byte halves is the shape
rust-alloc-p03 describes for its 0x2501790 element (their notes, not evidence here).

## Result

[probe/main.rs](probe/main.rs) defines `Outer` and keeps `drop_in_place::<Outer>`. [build.sh](build.sh) compiles it with
Rust 1.95.0 (ThinLTO, opt-level 3, overflow checks, an allocator that calls `_rjem_sdallocx`) for 1 and 16 codegen units.
The 1-unit body equals 0x5948250 and the 16-unit body equals 0x242ab30 outside their relocation fields; all 10 relocation
fields resolve to equal destinations, and the controls (one-bit changes, one-byte shifts) are rejected
([records.json](records.json), [offline.log](offline.log)).

Two layout points the probe needed: a two-variant enum with a u64 tag has a larger niche (2^64 - 2) than a Vec
capacity, so rustc places it first even when the Vec is declared, and dropped, before it; and the jle form at 1 unit
came out with `Option<Vec<_>>` fields, not plain `Vec<_>` (scratch probes, not recorded in this packet).

Limitations: the probe types are layout-equivalent stand-ins, not the original types. Relocation fields are checked by
operand resolution against #115, not by linking.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p08-order-row-box-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash $p/build.sh "$TMPDIR/rowbox"
python3 -B $p/tools/packet.py $p --rebuild --objects "$TMPDIR/rowbox/objects"
python3 -B $p/tools/packet.py $p --check
```

`tools/` is the shared rust-core matcher copied from RE-002-node115-rust-core-drop-glue.
