# RE-009 #3923: 1,378 remaining &dyn Visit item descriptors of the abci state-root visitors, as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 1,378 40-byte `.data.rel.ro` objects (55,120 B) of the form `[drop_in_place or 0, size, align, visit, children]`,
  named only by untagged `abci` code windows, are raw-equal to the vtables rustc 1.95.0 emits for stand-in types with the
  same drop presence, size and alignment (93 layouts), with every #115 relocation word in them checked against `.rela.dyn`.
  Registered as 1,378 data windows in [fp-abci-visit-descriptors.json](../../data-windows/fp-abci-visit-descriptors.json).
  No code window and no gate changes.
- This extends [RE-009-node115-abci-root-leaf-lists](../RE-009-node115-abci-root-leaf-lists/README.md), which registered
  the 74 descriptors named by its 140 model visitors and 24 u64 copies, and left 8 open because their drop word is a
  relocation where its model type had none. Those 8 (0x647ad00, 0x647ada0, 0x647adc8, 0x647ae40, 0x647ae90, 0x648eb98,
  0x648ecd8, 0x648edf0) are kept here with a stand-in type that has drop glue.

## Method (visitdesc.py, all output in [offline.log](offline.log))

1. `--scan` walks `.data.rel.ro` in 8-byte steps and takes every 40-byte object whose `.rela.dyn` words are exactly:
   RELATIVE at +0x18 and +0x20, both addends at the start of a registered code window with at least one of them `abci`,
   and either RELATIVE into `.text` at +0 (drop glue) or no word at +0 with 8 zero bytes; +8 (size) and +0x10 (align) carry
   no relocation, align is a power of two up to 4096 and size is a multiple of align. 1,502 objects qualify.
2. Code referrers: a byte scan of `.text` for REX.W RIP-relative `lea`/`mov` (as in the earlier packet). An object is kept
   when it has at least one code referrer, every referrer lies in an untagged `abci` code window, no registered data window
   (any registry file except this shard) overlaps it, and no code or data reference names an address inside it
   (+8 to +0x20). The last rule removes misframed objects: a 32-byte one-method vtable followed by another vtable also has
   RELATIVE words at +0x18 and +0x20, and code names the start of the following vtable.
3. Result: 1,378 kept, 117 already covered (the 74 root descriptors and 24 u64 copies of the earlier packet, Locus tables
   and others; see offline.log), 7 misframed (5 of them with `rust-std` or `node-runtime` referrers). 694 kept objects have
   a drop_in_place word, 684 have none. The kept objects have 2,158 code references from 727 windows and no data references.
4. `crate/src/lib.rs` (written by `--scan`) has one `repr(C, align(A))` type `[u8; S]` per layout with a two-method trait
   `Visit` (`visit`, `children`) and a `Drop` impl when the #115 object has drop glue. `--build` compiles it with
   `rustc +1.95.0 ... -C opt-level=3 -C codegen-units=1` (exact line in model.json); `--objects` follows each
   `dyn_<layout>` function to the 40-byte `.data.rel.ro` section it names and stores those 93 vtables in model.bin.
   Two builds gave the same object (digest in offline.log; the test rebuilds when rustc 1.95.0 is installed).
5. `--verify` checks every record against #115 (body digest, shape, relocation words) and, for kept records, that the
   model vtable of the same layout has R_X86_64_64 relocations at exactly the #115 offsets and equal bytes.
   1,378 of 1,378 are raw-equal.

## What this shows and what it does not

- Observation: the size, align and drop presence of each descriptor, and its relocation layout, equal a rustc 1.95.0
  vtable of a two-method trait for a type of that layout. The 24 non-relocation bytes of each window are the null or
  placeholder drop word, the size and the align, so the comparison is a layout check, not a type identification.
- Inference: these are item descriptors of the state-root visitor family: both method slots point at the starts of root
  visitor, constructor, leaf-forward or enum windows (fields `visit` and `children` in candidates.json). The item types
  are stand-ins; the packet does not say which Rust type each descriptor belongs to.
- Relocation addends are node #115 values from `.rela.dyn`, as in the other data-window packets; the method and drop
  slots are checked for kind and offset only, not against compiled functions.
- Owner: by code referrer under the registry at the commit in offline.log. A later owner move of a referring window shows
  up when `--scan` is rerun.

## Reproduce

```sh
P=research/work-items/RE-009-node115-abci-visit-descriptors
python3 $P/visitdesc.py --scan
python3 $P/visitdesc.py --build $TMPDIR/vd
python3 $P/visitdesc.py --objects $TMPDIR/vd
python3 $P/visitdesc.py --verify
python3 $P/visitdesc.py --register
python3 tools/run_tests.py --only tests/test_abci_visit_descriptors_115.py
```
