# RE-002 #11390 · Map::fold of collect() over [Half; 2] rows with a swapped u64 pair (4 FDEs, 2,408 B)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Rust-core lead part list (taken by rust-core-p07). Nothing is executed: the probe is only compiled.

## Observations (binary)

- 0x294b130..0x294b38a and 0x4fcef30..0x4fcf18a (602 B, shape 63ddff3f6e), 0x294ba70..0x294bcca and
  0x4fceb70..0x4fcedca (602 B, shape 0a2e8a3c47) are complete .eh_frame FDEs. None was registered on origin/main before
  this packet (`overlaps.py` prints 0 overlaps after adding them).
- Each folds a slice of rows (0x278 B for 63ddff3f6e, 0x288 B for 0a2e8a3c47) into a preallocated Vec of rows of the same
  size and writes the length back on return and on unwind (SetLenOnDrop). Callers: 0x2370d32, 0x22f0a62, 0x5b02324 and
  0x5b030e2 (each allocates len * row size first).
- Per row it builds a slice iterator over the first 0x240 (0x250) bytes and calls one function twice into a 0x120 (0x128)
  byte temporary, with r14 = 0 before the first call and 1 before the second; the landing pad passes (array, r14) to the
  registered array Guard drops of RE-002-node115-p08-half-guard-drop (0x29e3a80, 0x29e5650, 0x50eeea0, 0x50ef0b0).
- The tail is copied with the two u64 at row+0x240 and row+0x248 exchanged (pshufd 0x4e), then 16 bytes, a u64, 8+4
  bytes and a byte at +0x274 (+0x284 in the wide row).
- The copies 0x4fcef30 / 0x4fceb70 have the same bytes outside relocation fields, but their element callee differs:
  0x50a8630 (1239 B) instead of 0x296d3c0 (1022 B), 0x50a8b10 (1279 B) instead of 0x296cfa0 (1054 B).

## Inference

`rows.iter().map(|x| Row { u: x.u, a: x.b, b: x.a, q: x.q, h: x.h.clone(), r: x.r, s: x.s }).collect::<Vec<_>>()`:
the twice-called function is `<Cloned<slice::Iter<Half>> as UncheckedIterator>::next_unchecked` from
`<[Half; 2] as Clone>::clone` (from_trusted_iterator). The field order of the literal is fixed by the loads: the byte
and the first 32 tail bytes are read before the clone calls, the rest after. The 12 bytes at +0x268 (+0x278) are one
field (a `[u32; 3]` stand-in). The swap is semantic (the output holds the input pair exchanged), so this is not a
plain derived Clone. Row, Row2 and every field type are layout stand-ins; Half and WideHalf are the stand-ins of the
half-guard-drop packet with derive(Clone) added. The owner component is not established from the callers (no
first-party strings nearby): tagged `foundation` with dependency `rust-core`, like the guard drops.

## Result

[src/bin/half_row_fold.rs](src/bin/half_row_fold.rs), Rust 1.95.0, ThinLTO, 16 codegen units, overflow checks,
jemalloc 0.6.0. `rebuild.py --build DIR --write --discover` scanned every free FDE and found exactly these 4 windows:
2,408 B, 20 relocation fields (memcpy GOT slot, two element-clone calls, guard drop, _Unwind_Resume), 2,341 bytes
raw-equal, 0 differences outside relocation fields ([offline.log](offline.log), [records.json](records.json)).

Limitations: stand-in types; the element clones (0x296cfa0, 0x296d3c0, 0x50a8630, 0x50a8b10) are not compared. The
two copies reuse the compiled body although their element callee is a different function, which their labels state.
Relocation fields are checked by operand resolution against #115, not by linking. Exploration variants (Cloned::fold:
575/591 B; derived Clone with the tail declared first: 603 B; three scalar tail fields u64, u64, u32: 616 B) were run
in scratch and are not in offline.log; they are not evidence.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p07-half-row-map-fold
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B $p/rebuild.py
python3 -B $p/rebuild.py --build "$TMPDIR/hrf"
python3 -B $p/register.py
python3 $p/raw_equal.py
```
