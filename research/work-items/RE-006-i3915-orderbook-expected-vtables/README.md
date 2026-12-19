# RE-006 #3915: 50 single-method vtables of orderbook types (`dyn Expected`, `dyn Debug`), compared with compiled ones

- Component: `orderbook`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` strings. Registers 50 `.data.rel.ro` data windows (1,600 bytes; 43 landed in 365b54f990, 7 `Side` windows added since); no code window
  and no gate changes.

## Question

The [data inventory](../RE-006-i3915-orderbook-data-inventory/README.md) found 255 vtables used by orderbook functions
and no `.data.rel.ro` item compared. Can a family of them be compared with vtables rustc emits from source?

## Result: 50 vtables equal

[vtables.py](vtables.py) reads every single-method vtable of ours.elf whose slot is an `Expected::fmt` or
`Debug::fmt` of the [crate](crate/src/main.rs), and every vtable of `data.tsv` with a null drop word and one method.
It pairs a node vtable with a rebuilt one only when the 32 bytes are equal, the slot bodies have the same length, the
same rip-relative fields and equal bytes outside them, and the texts each body loads (with the length in `edx`) are
the same. Two families pair:

- 43 `dyn serde::de::Expected` vtables of 14 orderbook visitor types. Each crate type is a unit struct implementing
  `serde_core::de::Visitor` with the node's `expecting` text, so the vtable is `[null, 0, 1, <V as Expected>::fmt]`
  and the 25-byte method is the inlined `Formatter::write_str` of the literal.
- 7 `dyn Debug` vtables of `#[derive(Debug)] enum Side { Bid, Ask }`: `[null, 1, 1, <Side as Debug>::fmt]`, a
  42-byte method that picks `Bid` or `Ask` with `cmovne` and tail-calls `write_str`.

For every one of the 50 (see [offline.log](offline.log) and [records.json](records.json)):

- the 32 node bytes equal the 32 bytes of the rebuilt vtable in [ours.elf](ours.elf): null drop, size, align and a
  zero word at offset 24;
- the only dynamic relocation in the node extent is `R_X86_64_RELATIVE` at offset 24, and so is the only one in the
  rebuilt extent;
- its node addend is the slot function, whose bytes equal the rebuilt method outside its rip-relative
  displacements, and whose strings are the same texts.

The 50 vtables point to 34 distinct slot functions (27 `expecting` bodies and 7 `Side::fmt` bodies), which other
packets have already registered as orderbook code windows. Several types have two to four vtables (the same visitor in different
codegen units). Other visitors of this shape (`struct PerpData` with a risk slot, `tuple struct SideMap` and
`tuple struct Spot` with assets slots, and dependency field-identifier, boolean and error visitors) are left out.

## Registration

[fp-orderbook-expected-vtables.json](../../data-windows/fp-orderbook-expected-vtables.json) registers one data window
per vtable (32 bytes, `.data.rel.ro`). The source excerpt is the rebuilt vtable in [vtables.bin](vtables.bin) (the
15 vtables of ours.elf, 32 bytes each, in address order). The relocation field is the recorded RELATIVE entry, which
`tools/byte_progress.py` checks against #115's `.rela.dyn`. The registry loads all 50 as relocation-qualified,
with 24 non-relocation bytes each (raw-equal, since both relocation words are zero in the file). The windows inherit the orderbook owner of their slot functions. That covers the
nine wire-type vtables too (`OrderWireSerde`, `ModifyWire`, `TwapWireSerde`): if those slot functions are
moved to another component, these windows move with them.

## Build

rustc 1.95.0, `serde_core` 1.0.229 (locked, see [Cargo.lock](crate/Cargo.lock)), `opt-level = 3`, 16 codegen units,
`lto = "thin"`, the default linker. Without ThinLTO the method calls `Formatter::write_str` out of line (21 bytes
instead of 25), which is how #115 shows it was linked with cross-crate inlining. A build of the same crate from another
directory gives a byte-identical ours.elf ([rebuild.log](rebuild.log)).

## Limits

The method bodies are compared here only to tie each relocation to its target; they are counted under the code windows
that already register them, not here. The node vtables are found through the data inventory, so a vtable of this kind
that no inventoried orderbook function refers to directly is not listed.

## Reproduce

```sh
python3 research/work-items/RE-006-i3915-orderbook-expected-vtables/vtables.py
python3 tools/run_tests.py --only test_orderbook_i3915_expected_vtables_115.py
(cd research/work-items/RE-006-i3915-orderbook-expected-vtables/crate && cargo build --release --offline --locked)
```

Needs pyelftools and the pinned capture. `vtables.py --write` regenerates records.json, vtables.bin and the shard.
