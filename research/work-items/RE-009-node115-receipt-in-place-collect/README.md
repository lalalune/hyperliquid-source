RE-009: EVM receipt in-place collect (0x3d5ce90) and its guard drop (0x3d55320)
================================================================================

Result: both functions are rebuilt from source with rustc 1.95.0 and equal node #115 outside their relocation
fields. Every relocation destination is bound (10 of 10 and 8 of 8, see match.json). No field of rebuilt.bin is
filled from the target.

| Target | Size | Record | Raw equal | Masked |
| --- | ---: | --- | ---: | ---: |
| 0x3d5ce90..0x3d5d131 | 673 B | alloc::vec::in_place_collect::from_iter_in_place for Map<IntoIter<ReceiptWire>, Receipt::from> | 633 | 40 |
| 0x3d55320..0x3d55520 | 512 B | drop_in_place::<InPlaceDstDataSrcBufDrop<ReceiptWire, Receipt>> | 482 | 32 |

Observations (static, from the binary)
- 0x3d5ce90 takes the output pointer in rdi and the source vec::IntoIter in rsi (buf, ptr, cap, end), moves each
  40-byte element field by field (two 16-byte loads and a u16 at +0x20) to the start of the buffer, then drops the
  elements left behind inline: for each one a Vec of 0x50-byte items, each with a Vec of 32-byte values (dealloc
  cap << 5) and a bytes::Bytes (vtable call at +0x20), then the item buffer (cap * 0x50). It ends with
  <IntoIter<T> as Drop>::drop at 0x3d57780 (515 B, registered).
- The unwind path calls 0x3d57ed0 (239 B, registered as the drop of Vec<AlloyLog>) per remaining element, then
  0x3d55320 (this packet), then 0x3d57780.
- Direct callers: 0x29a9474 (in 0x29a6b90, owner table: evm lead), 0x560480a and 0x56087e5 (in 0x5601e50 and
  0x5605ee0, owner table: abci lead, inventories action-dispatch/exchange/evm).

Inferences
- The element is the EVM receipt layout used elsewhere in the repository (ReceiptWire in the spot_evm harnesses):
  tx type (u8), success (bool), cumulative gas used (u64), Vec<Log>, with Log = (address [u8; 20], topics
  Vec<B256>, data Bytes). The map moves every field unchanged; the names Receipt and TxType of the output type
  are model names. Any field-preserving map between two types with this layout gives the same code.
- Component evm (the receipt type and the evm caller), dependency rust-alloc: these are sysroot generic
  instances, not first-party code.

Build device
- With codegen-units = 2 the vec::in_place_collect and vec::into_iter instances end up in one unit, so
  forget_allocation_drop_remaining is inlined as in node #115. This count is a harness device that reproduces that
  placement; it is not a claim about the node crate settings. With codegen-units = 16 the instance is 202 B and the
  drop stays a call (control codegen-units-16 in offline.log). Moving the types into the caller module changes
  nothing at codegen-units = 2 (control types-in-caller-module); the separate rtypes module is kept from the probe.
  The 752 B candidate in the unmodified control is an unrelated instance in the cc build dependency.

Reproduce
    d=$(bash research/work-items/RE-009-node115-receipt-in-place-collect/build.sh $TMPDIR/ripc-out)
    python3 research/work-items/RE-009-node115-receipt-in-place-collect/match.py --object $d
    python3 research/work-items/RE-009-node115-receipt-in-place-collect/match.py --verify
    python3 research/work-items/RE-009-node115-receipt-in-place-collect/controls.py $TMPDIR/ripc-ctl

offline.log holds the commands and outputs of one such run. MIT.

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x3d55320 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
