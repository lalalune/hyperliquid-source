# RE-009 #3910: archive row drop glue 0x18a49a0 and 0x2781840 (drop_in_place<CheckedArchiveRow>, relocation-qualified)

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the target is read
as bytes, never loaded or run.

## Targets

Two complete .eh_frame FDEs of 696 bytes each, 0x18a49a0..0x18a4c58 and 0x2781840..0x2781af8.
They are copies of each other that differ only in four call destinations (BlockBody drop and three
unwind-path drops). Neither was registered. The work allocation listed them with the nearest label
"drop_in_place<L1Map<[u8;16],[u8;16]>> (0x2777090)"; that label is a shape neighbour only and is wrong
(0x2777090 is different code).

Callers (direct E8 calls in #115): 0x18a49a0 from the storage MessagePack reader 0x196b426 and
0x196bb6e; 0x2781840 from 0x231bd40, 0x231bdff, the storage archive pair iterator drop 0x28262a0 and the
foundation IntoIter drop 0x2827640.

## Observations

- The field offsets equal those of `drop_in_place::<CheckedArchiveRow>`
  (`EvmArchiveBlock<CheckedBlock, ReceiptWire, SystemTxWire, ReadPrecompileCalls, Address>`,
  src/node115-db/archive-block/checked.rs): header extra-data `Bytes` vtable drop at +0x40, BlockBody at
  +0x330, receipts at +0x378 (inlined loop, 40-byte elements, drop_in_place<ReceiptWire> 0x2310540),
  system transactions at +0x390 (0x2327e80), and the ReadPrecompileCalls L1Map at +0x3a8 with both arms
  inlined (BTreeMap IntoIter drop 0x24812e0; VecDeque slices 0x24af750).
- The same code with every offset +8 is the registered `(u64, CheckedArchiveRow)` pair glue 0x26b51d0
  ([RE-009-i3910-archive-pair-drop](../RE-009-i3910-archive-pair-drop/README.md)). This packet reuses that
  packet lockfile, vendored path patches, profile (ThinLTO, 16 units) and inlining-context users, and
  adds one never-inlined user, `pairs::push_row(&mut Vec<CheckedArchiveRow>, CheckedArchiveRow)`, so the
  bare row glue is emitted.
- [offline.log](offline.log): the rebuilt ELF holds two 696-byte FUNC copies of the row glue (2 distinct
  bodies). The lower copy (0x28400) is relocation-qualified against both targets: 0x18a49a0 616 raw-equal
  bytes, 0x2781840 612 raw-equal bytes, 96 relocation bytes (24 four-byte fields), 0 non-relocation
  differences each. Each of the 24 fields is bound by its emitted ELF relocation symbol to the #115
  destination named in match.py (11 destinations per target); GOT loads resolve through #115 .rela.dyn.
  [rebuilt.hex](rebuilt.hex) stores that one compiled body once per target (offsets 0 and 696).
- Controls ([controls.py](controls.py)): a one-bit change at each of the 600 non-relocation bytes is
  rejected 600/600 for both targets; starts shifted by 16 bytes are rejected. The unchanged pair-drop
  probe (no bare row user) emits no standalone row glue (0 symbols), so `push_row` is what instantiates it.

## Method and limits

Relocation fields are compared as fields: their bytes are not filled from #115, and the relocated values
are not reproduced by a link at #115 addresses. One compiled body serves both copies; the copies differ in
callees only, and each callee binding is checked by symbol name. `push_row` and the other users in
`probe.rs` are build devices that set the inlining context, not claims about #115 source. The Rust type
name is the repository reconstruction; #115 has no symbols.

Callee identifications this packet adds (by rebuilt relocation symbol; those windows are registered by
other packets and not changed here): 0x18a4f00 and 0x2781b80 are drop_in_place<Vec<ReceiptWire>>,
0x18a86d0 and 0x27839f0 drop_in_place<Vec<SystemTxWire>>, 0x1896930 and 0x277cea0
drop_in_place<UniqueMap<Address, UniqueMap<ReadPrecompileInput, ReadPrecompileResult>>>, 0x188f050 and
0x277aef0 drop_in_place<BlockBody<EthereumTxEnvelope<TxEip4844>>>.

Owner: storage (the archive row type belongs to storage), dependency rust-core (compiler drop glue).

Registry: these two windows replace the rows node115-harness-rematch-06-18a49a0 and
node115-harness-rematch-06-2781840 (foundation, "type not identified", 17 of 24 references agree), which
were registered on main while this packet was in review. The census records of
[RE-002-node115-harness-rematch-06](../RE-002-node115-harness-rematch-06/README.md) are unchanged; only its
two shard rows are removed, so each extent is credited once.

## Reproduce

    bash research/work-items/RE-009-i3910-archive-row-drop/rebuild.sh "$TMPDIR/i3910-row-rel"
    python3 -B research/work-items/RE-009-i3910-archive-row-drop/match.py
    python3 -B research/work-items/RE-009-i3910-archive-row-drop/controls.py
