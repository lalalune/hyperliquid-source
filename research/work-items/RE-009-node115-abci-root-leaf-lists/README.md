# RE-009 #3923: u64 leaf descriptor and the two static one-leaf lists of the abci state-root visitors, as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: three `.data.rel.ro` objects that only abci state-root code uses are raw-equal to the objects rustc 1.95.0 emits
  for the root-visitor model of [RE-002-node115-elf-root-shapes](../RE-002-node115-elf-root-shapes/README.md), with every
  relocation word of node #115 in them checked. Only the descriptor is registered, as 1 data window (40 B, 2 relocation
  words, 24 bytes outside them) in [fp-abci-root-leaf-lists.json](../../data-windows/fp-abci-root-leaf-lists.json). The two
  lists are 16 B of relocation words only, which the data-window comparison refuses ("No comparable non-relocation data
  bytes"); they stay checked records in records.json, not windows. No code window and no gate changes.

| Address | Size | Object | Relocation words in #115 |
| --- | ---: | --- | --- |
| 0x648e1f0 | 40 | `<u64 as Visit>` descriptor: drop none, size 8, align 8, `visit`, `children` | +0x18 -> 0x14199b0, +0x20 -> 0x14196d0 |
| 0x648e5d8 | 16 | `&[&1u64 as &dyn Visit]`, the tail of a present option (`group(out, [&[item], &[&1u64]])`) | +0 -> 0x459280 (u64 1), +8 -> 0x648e1f0 |
| 0x648e5e8 | 16 | `&[&0u64 as &dyn Visit]`, the tail of an absent option (`group(out, [&[], &[&0u64]])`) | +0 -> 0x459348 (u64 0), +8 -> 0x648e1f0 |

## Observations (all in [offline.log](offline.log))

- References: a byte scan of `.text` for every REX.W RIP-relative `lea`/`mov` finds 27 sites naming the descriptor and
  66 naming each list. Each site lies in a different registered code window, and every one of those windows is an
  untagged `abci` window (the option and array visitors of RE-002-node115-elf-root-shapes and its neighbours). The only
  `.rela.dyn` words that name the descriptor are the two list slots 0x648e5e0 and 0x648e5f0; no relocation names either list.
- The two descriptor method slots point at the starts of the abci windows `node115-fp-abci-low-root-14199b0` (8-byte leaf
  writer) and `node115-abci-leaf-constructor-14196d0` (leaf constructor), in the order `visit`, `children` of the model trait.
- The list slots point at 8-byte `.rodata` words holding 1 and 0, and at the descriptor.
- In the model object (large-payload build of build.sh) the descriptor is one 40-byte `.data.rel.ro` input section with
  relocations at +0x18 (`<u64 as root::Visit>::visit`) and +0x20 (`children`), and each list is one 16-byte section
  with relocations at +0 (`.rodata.cst8`, value 1 or 0) and +8 (the descriptor). The small-payload build has no u64
  descriptor (logged as "no record"); it is not used.

## Limits

- The list bodies are 16 zero bytes on both sides (every word is a RELATIVE placeholder), so their raw equality on its
  own says little; what the packet checks is the relocation structure above, on both sides. They are not credited.
- Relocation addends are node #115 values from `.rela.dyn`, as in the other data-window packets.
- The two 8-byte `.rodata` constants (0x459280, 0x459348) are not registered: they sit in a merged constant pool and their
  owner is not settled by this scan.
- The code scan only reads REX.W `lea`/`mov` forms; another instruction form naming an object would be missed. The
  owner rule reads the current registry shards, so a later owner move of a referencing window shows up in `--scan`.

## Reproduce

```sh
P=research/work-items/RE-009-node115-abci-root-leaf-lists
python3 $P/leaves.py --scan
python3 $P/leaves.py --build $TMPDIR/rlb
python3 $P/leaves.py --objects $TMPDIR/rlb
python3 $P/leaves.py --verify
python3 $P/leaves.py --register
python3 tools/run_tests.py --only tests/test_abci_root_leaf_lists_115.py
```
