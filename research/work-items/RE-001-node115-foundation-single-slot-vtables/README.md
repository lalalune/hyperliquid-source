# RE-001 #3906: 51 single-method `Debug` and `Expected` vtables that foundation code references, compared with compiled ones

- Component: `foundation` (issue #3906), data closure. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. Addresses are ELF virtual addresses.
- Claim status: observation for the 24 header bytes and the relocation layout of each vtable. Inference for the trait
  and the method, taken from the label of the registered code window that the method word points at, and for the owner,
  taken from that window's component. Registers 51 `.data.rel.ro` data windows (1,632 bytes). No code window,
  denominator or gate change. Partial: the data closure stays open.

## Method

The [foundation data closure](../RE-001-node115-foundation-data-closure/README.md) listed 105 open `.data.rel.ro` targets
that look like vtables (zero drop word, relocated word at offset 24) after
[RE-001-node115-foundation-expected-vtables](../RE-001-node115-foundation-expected-vtables/README.md). `vtables.py --write`
snapshots into [targets.tsv](targets.tsv) every such target whose word at +24 relocates to the start of a registered code
window, where no other data window overlaps the 32 bytes, and where the window label names `Debug` (or a `&T::fmt`) or
serde `Expected` / `Visitor::expecting` and does not say "unmatched" (51 rows at the last `--write`).

The rebuilt side is the [crate](crate/src/main.rs) (rustc 1.95.0, serde_core 1.0.229, ThinLTO, 16 codegen units,
v0 mangling). It makes one no-drop trait object per (trait, size, align) seen in the targets. Real types where the slot
label names them: `bool`, `&str`, `&T` (as `&Local`), `<&str as Expected>`; layout stand-ins otherwise
(`[u64; N]` structs of 24, 32, 56 and 64 bytes; serde_yaml's `ExpectedSeq(usize)` shape; a zero-sized `Expected`).
[rebuild.log](rebuild.log) rebuilds `ours.elf` in a fresh target directory to the same SHA-256.

A node vtable pairs with the rebuilt vtable of the same trait, size and align when:

- its 32 bytes are `[0, size, align, 0]` and the 24 header bytes equal the rebuilt ones;
- the only dynamic relocation in the 32 bytes is `R_X86_64_RELATIVE` at +24, whose addend is the slot window start
  (the value comes from the #115 `.rela.dyn`; the rebuilt slot is a zero-filled `R_X86_64_RELATIVE` too).

Both traits have exactly one method and no supertrait, so a vtable of either is 32 bytes. The method bodies are not
compared here: the method identity rests on the registered slot windows.

## Result: 51 vtables pair, 1 refused

[offline.log](offline.log) lists every row. By rebuilt type: `&Local` 27, `L32` 9, `&str` 4, `L64` 4, `L56` 4, `bool` 1, `Zst` 1, `L24` 1. Owners, from the slot window: foundation 34, orderbook 14, consensus 1, action-wire 1, staking 1.
Rows of the first run (79 pairs) whose extents main registered first were dropped before landing: `&T` Debug vtables now in
`dep-core-ref-debug-vtables.json`, 11 format-args `Expected` vtables in `fp-assets-quantity-expected.json`, and a few in the
sysroot-data and vaults-relro shards. `--write` skips targets that another data window overlaps. Revision 2026-12-23 (b): four more dropped the same way
(0x64278d8, 0x646fb08, 0x64ac240 `&str as Expected`, now in `i11363-data-objects-harnesses-w1.json`; 0x6433260 `&&User` Debug).
Revision 2026-12-23 (c): rerun after the refreshed data closure listed new vtable-shaped targets; five more pair (0x63fde18, 0x63fde70, 0x6444058, 0x6496638, 0x649faf0).

Refused: `0x63ffe60`, whose slot window is labelled `<AddrParseError as Debug>::fmt` while the vtable says size 0 and
`AddrParseError` is one byte; the label or the slot is shared, so it stays open.

## Not covered

Multi-slot `FnOnce` (`Once` shims, see [RE-001-node115-foundation-once-vtables](../RE-001-node115-foundation-once-vtables/README.md)) and `fmt::Write` vtables, one slot with
no trait in its label (`0x64a17f0`, `ABCI state diagnostic quoted`), slots in unregistered code, and the refused row stay open.

## Reproduce

```sh
(cd research/work-items/RE-001-node115-foundation-single-slot-vtables/crate && cargo build --release --offline --locked)
python3 research/work-items/RE-001-node115-foundation-single-slot-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_foundation_single_slot_vtables_115.py
```
