# RE-007 node #115 dex-registry: set a price pair on kind-selected targets, 3 copies plus 2 collect helpers

Issue #3920. MIT. Status: partial (5 windows relocation-qualified; the module gate stays open).

## What this packet shows

Observation (disassembly of #115): the three functions 0x54cf1b0, 0x54cf3c0 and 0x2bf2a60
(525 B each) take `(state, kind: u8, a: f64, b: f64)`, branch on a four-entry jump table,
build a `Vec` of pointers to 16-byte `(f64, f64)` slots, write `(a, b)` into every slot,
free the Vec and call one per-copy function with `(state, kind)`:

| kind | slots |
|---|---|
| 0 | state field +0x1760 (layout A) / +0xbf0 (layout B) |
| 1 | state field +0x4bf8, then one slot per entry of the L1Map at +0x4bc8 (VecDeque of 0x130-byte pairs or BTreeMap), collected by 0x5b97860 / 0x234d370 |
| 2 | +0x4940 / +0x3dd0 |
| 3 | +0x49f8 / +0x3e88 |

Layout B has every field 0xb70 lower, the same shift as RE-007-node115-dex-registry-st1-cancel-twins.
0x54cf3c0 is layout A (called from 0x53981bd); 0x54cf1b0 and 0x2bf2a60 are layout B
(0x54cf1b0 is called from 0x538d39d). The per-copy callees are 0x54ca6b0, 0x54cae80 and
0x2beecd0; they are relocation fields here and are not compared.

The collect helpers are `alloc` `SpecFromIterNested::from_iter` for
`Chain<Once<&mut Px>, Map<L1Map IterMut, |(_, v)| &mut v.px>>`. They call the registered
`L1Map::IterMut::next` 0x4e19e90 (K = 176 B, V = 128 B) and take the slot at V + 0x38.
They are tagged `foundation` / dependency `rust-core`.

Inference: the slot is a price pair on a per-dex or per-asset record and `kind` selects which
record set gets it. Unknown: the real names of the state, the kind enum and the callee.

## Source

`probe/src/st.rs` holds the function (one macro, instantiated for layout A `St` and layout B
`St1`); `probe/src/l1map.rs` is the L1Map stand-in from the RE-012 borrow-lend harness with a
delegating `size_hint`. Types are layout stand-ins: K = `[u64; 22]`, V = 128 B with the pair at +0x38.

## Method

`python3 verify.py` checks the committed bodies against #115 outside relocation fields and
flips every other byte. `python3 verify.py --rebuild` rebuilds the probe (rustc 1.95.0, cargo
release, codegen-units 16, ThinLTO, jemalloc) and re-runs the controls. Relocation fields are
masked; none is filled from #115.

Controls (offline.log): `--cfg px0` (pair at V + 0) and `--cfg no_size_hint` (no
`size_hint` on the L1Map iterator) break both collect helpers and leave the three main
windows qualified; `--cfg direct` (write the slots in place, no Vec) gives 440 B against 525
for the three main windows.

Registration note (2026-12-22): the Vec collect copies 0x234d370 and 0x5b97860 were registered first, also from
source and relocation-qualified, by RE-007-i3920-dex-pair-target-collect, so this packet registers only its three setter
windows (1575 B). That packet's rows for the setters 0x2bf2a60 and 0x54cf1b0 did not qualify (two stack stores in a
different order); the qualified rebuilds from this packet replace them in the registry.
