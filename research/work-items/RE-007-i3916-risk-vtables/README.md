# RE-007 #3916: 13 vtables read only by risk code (`dyn Expected`, `dyn Debug`), compared with compiled ones

- Component: `risk`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every vtable word, relocation and slot body compared below; inference for the type
  names (from the `expecting` and `Debug` texts the slots load). Registers 13 `.data.rel.ro` data windows (416 bytes)
  in `research/data-windows/fp-risk-vtables.json`. No code window and no gate change.

## Question

Which `.data.rel.ro` objects do only registered `risk` code windows refer to, with no data window covering them yet,
and can the vtables among them be compared with vtables rustc emits from source?

## Result

[scan.py](scan.py) walks the FDE graph of `RE-001-node115-fde-component-ownership` and lists every `.data.rel.ro`
address that a risk code window loads, that no other code component loads, that no other data window covers, and that
has the shape of a single-method vtable (RELATIVE word at +24, none at +8 or +16): 21 vtables
([candidates.tsv](candidates.tsv), [scan.log](scan.log)).

[vtables.py](vtables.py) is the [orderbook vtable tool](../RE-006-i3915-orderbook-expected-vtables/README.md)
with the candidate list read from `candidates.tsv`, the crate in [crate/](crate/src/main.rs) and `REGISTERED = (risk,)`.
A node vtable pairs with a rebuilt one only when the 32 bytes are equal, the slot bodies have the same length, the
same masked fields and equal bytes outside them, the same outside calls (each equal outside its relocation fields) and
the same loaded texts. 13 pair ([offline.log](offline.log)):

| Kind | Types | Vtables | Slot |
| --- | --- | ---: | --- |
| `dyn Expected` `[null, 0, 1, fmt]` | `UserState`, `FundingTracker` x2, `OracleKindMap`, `OracleKind`, `Leverage::Isolated`, `ReferenceOracleMode` | 7 | 25-byte `write_str` of the literal |
| `dyn Debug` | `PositionIndex` `[null,16,8]`, `&PositionIndex` `[null,8,8]` | 2 | 214 / 217 B |
| `dyn Debug` | `RawLeverage`, `MarginTableId` `[null,4,4]` | 2 | 293 B, two calls of the 0x46dc560 integer formatter |
| `dyn Debug` | `Leverage` `[null,16,8]` (`Cross(RawLeverage)`, `Isolated { leverage, raw_usd }`) | 1 | 499 B |
| `dyn Debug` | `CumFunding` `[null,24,8]` | 1 | 260 B |

Every slot is a registered `risk` code window (`slot_window` in [records.json](records.json)).

Notes on the types:

- `MarginTableId` pairs only as a newtype of `NonZeroU32`: with `u32` the slot calls a different integer formatter
  instance than #115 (0x46dc560, the one `RawLeverage` calls too). The vtable size 4 / align 4 is observed; that the
  field is `NonZeroU32` rather than another 4-byte type with the same formatter is an inference.
- `Leverage::Cross` is a tuple variant: a struct variant `Cross { leverage }` gives other texts and no pair.
- For `PositionIndex` and `&PositionIndex`, `referenced_vtables_texts_equal` is `false`: the field vtable the slot
  loads (`asset`) has the assets window 0x38db4d0 as its slot in #115, while the crate uses `usize`. The vtable words
  and slot bytes are equal; the field type is not compared and is not claimed.
- `Fx` is an opaque 8-byte stand-in for the fixed-point field types; its `Debug` is not compared.

Not registered (8 of 21 candidates): their slot is a window of another component, or no rebuilt type matches them:
`0x64788c0` and `0x64841b0` (slot 0x38db4d0, `assets`), `0x64847e8` and `0x648ce28` (0x46dcc40, `assets`),
`0x648ce48` (0x42167b0, `assets`), `0x64848a0` and `0x648c810` (0x4301aa0, `consensus`), and `0x6479d10`
(a 112-byte type with drop slot 0x3d57b80 and method 0x46ef6d0, not rebuilt).

## Method and controls

- The crate is built twice from clean copies with rustc 1.95.0, ThinLTO, `codegen-units=16`, v0 symbol mangling
  (`crate/.cargo/config.toml`); both builds and the committed `ours.elf` have the same SHA-256 ([rebuild.log](rebuild.log)).
  `ours.elf` is read as data; nothing is run, and the capture is never executed.
- The only masked fields are rip-relative displacements and rel32 fields of calls and jumps that leave the slot body.
- Controls in `tests/test_risk_i3916_vtables_115.py`: a changed size word and a wrong slot relocation are refused.
- `overlaps.py` prints no overlap after registration.

## Replay

```
python3 research/work-items/RE-007-i3916-risk-vtables/scan.py
python3 research/work-items/RE-007-i3916-risk-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_risk_i3916_vtables_115.py
```
