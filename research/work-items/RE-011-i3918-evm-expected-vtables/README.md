# RE-011 #3918: 114 `dyn serde::de::Expected` vtables of evm visitor types, compared with compiled ones

- Component: `evm` (issue #3918). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for every byte, relocation and slot body compared below. Inference for the visitor type
  names, which come from the `expecting` texts. Registers 48 new `.data.rel.ro` data windows (1,536 bytes). The other 66
  of the 114 vtables were already registered by packets that landed first (35 as `node115-vaults-relro-*`, 25 as `node115-evm-wire-diagnostic-*`, 3 as `node115-dobjw-*`, 2 as `node115-fdc-expected-vtable-*`, 1 as `node115-i11363-dobj-w1-*`;
  the vaults-relro ones mostly carry component foundation with dependency vendored-crates). They are compared
  here and not registered again (third column of [nodes.tsv](nodes.tsv), recomputed by `discover.py --write`). No code window and no gate changes.
- Pattern: [RE-006 orderbook expected vtables](../RE-006-i3915-orderbook-expected-vtables/README.md).

## Question

Serde-derived visitors coerce `&__Visitor` to `&dyn Expected` for their errors, so the node keeps one vtable
(drop, size, align, Expected::fmt) per visitor type and codegen unit. Do the evm ones equal what rustc emits?

## Result: 114 vtables equal

[discover.py](discover.py) lists every vtable of the RE-001 decoder (`features.Features.vtables`) with a null drop word,
size 0, align 1 and one method that is a registered evm window labelled as a `Visitor::expecting` body: 114 vtables
over 75 slot functions with 28 distinct texts (`struct HyperEvm`, `struct TxEip1559Wire`, `enum EvmDbSerde`,
`struct variant EvmDbSerde::NoEvmDb` and others; every row is in [offline.log](offline.log)). The list is frozen in
nodes.tsv.

The [crate](crate/src/main.rs) defines one zero-sized visitor per text whose `expecting` writes that text, and returns
each as `&'static dyn Expected` from an `inline(never)` function. It is built with rustc 1.95.0, release, thin LTO and
16 codegen units ([rebuild.log](rebuild.log): two builds in fresh directories give the same binary, committed as
`ours.elf`). [vtables.py](vtables.py) pairs a node vtable with a rebuilt one only when:

- the 32 bytes are equal (words 0, 0, 1, 0 in the file in both),
- the only dynamic relocation in the 32 bytes is `R_X86_64_RELATIVE` at +24 naming the slot,
- the slot body has the rebuilt length (25 bytes, the registered window extent), equal bytes outside the
  rip-relative displacement (offsets 14 to 17), no direct call or jump leaving it, and the same text loaded with its
  length in `edx` (the inlined `Formatter::write_str`, an indirect tail jump through the `fmt::Write` vtable).

Each of the 114 pairs with exactly one rebuilt vtable. Negative controls on the first row: a flipped slot byte outside
the mask, a text length one byte shorter, a size word of 8 and an extra relocation at +0 each find no pair; the
unchanged row finds one.

## Reproduce

From the repository root on Linux x86-64 with Python 3, capstone and pyelftools (no network, no node execution):

```sh
python3 research/work-items/RE-011-i3918-evm-expected-vtables/discover.py
python3 research/work-items/RE-011-i3918-evm-expected-vtables/vtables.py
(cd research/work-items/RE-011-i3918-evm-expected-vtables && sha256sum -c MANIFEST.sha256)
```

`vtables.py --write` regenerates records.json, vtables.bin and `research/data-windows/fp-evm-expected-vtables.json`;
without it the script checks that all three equal the recomputation. Rebuilding ours.elf needs the offline cargo
registry with serde_core (Cargo.lock; command in rebuild.log).

## Limits

- The data windows cover the 32-byte vtables only. The slot bodies are the existing registered evm code windows.
- Type names are inferred from the texts. Two node types with the same text give the same vtable; the comparison
  cannot tell them apart.
- discover.py reads the live registry. A later owner move of a slot window changes its result and the component of
  the registered vtable (vtables.py takes the component of the slot window).
- Single-method vtables of evm slots with a drop slot or a non-zero size (std `PoisonError` and `SendError` Debug
  vtables, for example) are not part of this packet.
