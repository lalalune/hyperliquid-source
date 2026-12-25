# RE-009 #3923: u64 leaf descriptor, the two static one-leaf lists, 74 item descriptors and 24 u64 descriptor copies of the abci state-root visitors, as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: three `.data.rel.ro` objects that only abci state-root code uses are raw-equal to the objects rustc 1.95.0 emits
  for the root-visitor model of [RE-002-node115-elf-root-shapes](../RE-002-node115-elf-root-shapes/README.md), with every
  relocation word of node #115 in them checked. Only the descriptor is registered, as 1 data window (40 B, 2 relocation
  words, 24 bytes outside them) in [fp-abci-root-leaf-lists.json](../../data-windows/fp-abci-root-leaf-lists.json). The two
  lists are 16 B of relocation words only, which the data-window comparison refuses ("No comparable non-relocation data
  bytes"); they stay checked records in records.json, not windows. The same build also gives 74 item descriptors (below). No code window and no gate changes.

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

## Copies of the u64 descriptor (copies.py)

- rustc emits a vtable in every codegen unit that needs it, so the u64 descriptor appears more than once. [copies.py](copies.py)
  takes every 40-byte `.data.rel.ro` object of #115 whose only relocation words are RELATIVE at +0x18 -> 0x14199b0 and
  +0x20 -> 0x14196d0, the two slots of 0x648e1f0, and compares its bytes with the same model object in probe.bin.
- Result ([offline.log](offline.log), [copies.json](copies.json)): 33 such objects, all raw-equal to the model. 6 are already
  covered (0x648e1f0 above, and 0x64652c8, 0x646aa78, 0x6482968, 0x6488138, 0x648f680, which descriptors.py registered as
  item descriptors of a matched visitor). 3 are dropped because a code referrer lies outside every registered window and outside
  every abci inventory row: 0x644b500 and 0x644b5f0 (referrer 0x2b7f5b0, owners lead info-api) and 0x6473ff8 (one of
  154 referrers in 0x3b82f10, no owner). 24 are kept: every code referrer is in an untagged abci window, or (0x64a8390,
  0x64a8480) in the root capture job 0x54423c0, a row of RE-009-node115-abci-function-inventory with owners
  `component:abci`, the rule of RE-009-node115-abci-expected-strs. They are registered as 24 data windows (960 B,
  16 relocation bytes each) in
  [fp-abci-root-leaf-copies.json](../../data-windows/fp-abci-root-leaf-copies.json).
- Inference, not observation: the copies are the same Rust vtable (same size, alignment, drop and methods); the model type
  is the stand-in `u64` of the root-shapes packet. Raw equality of the 16 relocation bytes says nothing (RELA placeholders);
  the relocation layout and addends are what is checked there.

## Item descriptors of the 140 matched root visitors (descriptors.py)

- Method: the root-shapes packet pairs each of its 140 #115 visitors with one model body `root_N` and checks only the
  size and alignment words of the item descriptors. [descriptors.py](descriptors.py) builds the same model, follows every
  PC32 relocation of `root_N` that names a 40-byte `.data.rel.ro` section, and takes the #115 descriptor that the visitor
  names at the same code offset. One model descriptor per #115 address (checked), 83 #115 descriptors in all (the u64
  descriptor 0x648e1f0 above is left to leaves.py).
- A descriptor is kept when its 40 bytes are raw-equal, its #115 relocation words are RELATIVE into `.text` at exactly
  the model's relocation offsets, and every REX.W RIP-relative reference to it lies in an untagged abci window.
- Result ([offline.log](offline.log), [descriptors.json](descriptors.json)): 74 kept and registered as data windows
  (2,960 B) in [fp-abci-root-descriptors.json](../../data-windows/fp-abci-root-descriptors.json).
  Dropped: 8 whose #115 descriptor has a drop-glue pointer at +0 where the model has none (0x647ad00, 0x647ada0, 0x647adc8,
  0x647ae40, 0x647ae90, 0x648eb98, 0x648ecd8, 0x648edf0: raw bytes look equal only because the word is a RELA
  placeholder, so the model type is wrong there and these stay open); 1 with a referrer outside every registered window
  (0x6473ff8, a copy of the u64 descriptor). 0x6482968 (another u64 descriptor copy) and 0x64884f8 were in that group
  in the first version of this packet (72 windows, 2,880 B); their last unregistered referrers are now registered abci
  windows on main, so the rerun keeps them.
- Limit: only the drop, size and alignment words are compared as bytes. The method slots are #115 addends and are checked
  only for kind and range, not against named functions, so a kept descriptor shows that the visitor and the model agree on
  the item's size, alignment and drop presence, not which item type it is (the model's type names are stand-ins).

## RE-009 #3923 follow-up on the last previously unowned u64 reference

After registration of the [Locus enum visitor](../RE-009-node115-abci-locus-enum-map/README.md),
the original owner replay rejected `0x6473ff8`. The [Linux check](locus-successor.log)
compares the live instruction sites with the independent list in
[copies.json](copies.json). Just one of the 154 sites lacked an owner in
that list. In the #115 visitor at `[0x3b82f10, 0x3b83126)`, the seven bytes
at `0x3b83024` decode as a RIP-relative load of the descriptor address.
The next PC plus `0x28f0fcd` gives `0x6473ff8`. The model has its PC32
relocation at byte 279. Both descriptor words at offsets 24 and 32 carry
RELATIVE relocations to `0x14199b0` and `0x14196d0` respectively.

The live scan accounts for all 154 sites in ABCI windows and finds no
incoming data references. The verifier checks the recorded and active
owners separately, including the exact visitor, its operand and both
registration digests. It still reproduces the 74 selections recorded in
[descriptors.json](descriptors.json). The Locus packet already owns the
40 bytes, so this replay adds no window. Controls reject a changed owner,
a dependency label, a different successor, a one-byte shift and lost or
duplicated sites.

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
python3 $P/descriptors.py --objects $TMPDIR/rlb
python3 $P/descriptors.py --verify
python3 $P/descriptors.py --register
python3 $P/copies.py --scan
python3 $P/copies.py --verify
python3 $P/copies.py --register
python3 tools/run_tests.py --only tests/test_abci_root_leaf_lists_115.py
```
