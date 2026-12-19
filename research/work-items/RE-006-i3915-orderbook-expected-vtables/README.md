# RE-006 #3915: 43 `dyn serde::de::Expected` vtables of orderbook visitors, compared with compiled ones

- Component: `orderbook`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and body compared below. Inference for the type names, which
  come from the `expecting` strings. Registers 43 new `.data.rel.ro` data windows (1,376 bytes); no code window
  and no gate changes.

## Question

The [data inventory](../RE-006-i3915-orderbook-data-inventory/README.md) found 255 vtables used by orderbook functions
and no `.data.rel.ro` item compared. Can a family of them be compared with vtables rustc emits from source?

## Result: 43 of 43 equal

[vtables.py](vtables.py) selects the vtables of `data.tsv` that have a null drop word, size 0, align 1 and one method
whose 25-byte body is `Formatter::write_str` of a literal (the inlined form: `mov rdi,[rsi]; mov rax,[rsi+8];
mov rax,[rax+0x18]; lea rsi,[rip+text]; mov edx,len; jmp rax`). It keeps the 43 whose literal names one of the 14
orderbook types the [crate](crate/src/main.rs) defines. Each crate type is a unit struct implementing
`serde_core::de::Visitor` with that `expecting` text; a function returns it as `&dyn Expected`, so rustc emits the
vtable `[drop, size, align, <V as Expected>::fmt]`.

For every one of the 43 (see [offline.log](offline.log) and [records.json](records.json)):

- the 32 node bytes equal the 32 bytes of the rebuilt vtable in [ours.elf](ours.elf): words `0, 0, 1` and a zero
  word at offset 24;
- the only dynamic relocation in the node extent is `R_X86_64_RELATIVE` at offset 24, and so is the only one in the
  rebuilt extent;
- its node addend is the slot function, and that function's 25 bytes equal the rebuilt `<V as Expected>::fmt`
  outside the four-byte string displacement, and both strings are the same text.

The 43 vtables point to 27 distinct slot functions, which other packets have already registered as orderbook code
windows. Several types have two to four vtables (the same visitor in different
codegen units). Other visitors of this shape (`struct PerpData` with a risk slot, `tuple struct SideMap` and
`tuple struct Spot` with assets slots, and dependency field-identifier, boolean and error visitors) are left out.

## Registration

[fp-orderbook-expected-vtables.json](../../data-windows/fp-orderbook-expected-vtables.json) registers one data window
per vtable (32 bytes, `.data.rel.ro`). The source excerpt is the rebuilt vtable in [vtables.bin](vtables.bin) (the
14 vtables of ours.elf, 32 bytes each, in text order). The relocation field is the recorded RELATIVE entry, which
`tools/byte_progress.py` checks against #115's `.rela.dyn`. The registry loads all 43 as relocation-qualified,
with 24 non-relocation bytes each. The windows inherit the orderbook owner of their slot functions. That covers the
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
