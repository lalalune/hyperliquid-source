# RE-011 node 115: Reth115 wire block -> node EVM block 0x176cc20, its tx collect 0x176ef00, drop_in_place<EvmBlock> 0x176bf90 and the header-hash once_cell closure 0x176ecf0 (relocation-qualified match)

Target: node 115 (sha256 a6e2897c...5301), four complete .eh_frame FDEs:
0x176cc20..0x176ce7d (605 B), 0x176ef00..0x176f0ab (427 B), 0x176bf90..0x176bfe0 (80 B) and
0x176ecf0..0x176ed31 (65 B). 0x176cc20 is the inverse of
0x176b890 (RE-011-node115-evm-block-wire-176b890): it turns the Reth115 wire block back into the node block.
0x176ef00 is the `Vec<TransactionSignedWire> -> Vec<TransactionSigned>` collect it calls.

## Observations (from `offline`.log)
- `verify.py --rebuild`: both linked harness bodies have the target length (605 B, 427 B) and 0 shape-diff lines
  (calls, jumps and rip-relative operands masked); the rebuilt bodies equal `built-*.bin`.
- `qualify.py --rebuild`: the post-ThinLTO object bodies (`object-blocknode.bin`, `object-txnode.bin`) equal the
  complete target FDEs outside the relocation fields:
  - 0x176cc20: 561 raw-equal bytes, 12 relocations (48 masked bytes), 0 unequal non-relocation bytes;
  - 0x176ef00: 385 raw-equal bytes, 11 relocations (44 masked bytes), 0 unequal non-relocation bytes;
  - 0x176bf90: 64 raw-equal bytes, 4 relocations (16 masked bytes), 0 unequal non-relocation bytes;
  - 0x176ecf0: 61 raw-equal bytes, 1 relocation (the GOT load of `Header::hash_slow`, slot 0x64df880), 0 unequal.
  Every exact relocation symbol decodes to one target destination and distinct symbols to distinct destinations.
  No data literals are referenced.
- Reachability: 0x176cc20 has no direct caller; one `R_X86_64_RELATIVE` GOT slot 0x64e22d8 (addend 0x176cc20) is
  read by `call [rip+..]` at 0x41d5da5. 0x176ef00 has one direct caller, 0x176cc98 inside 0x176cc20.
- Destinations of 0x176cc20: the collect 0x176ef00, once_cell `OnceCell::initialize` 0x176eca0 (registered
  elsewhere), drop_in_place<BlockBody> 0x176bde0, drop_in_place<Vec<Header>> 0x176c350, memcpy, sdallocx,
  panic_in_cleanup, `_Unwind_Resume`. Destinations of 0x176ef00: `From<TransactionSignedWire> for
  TransactionSigned` through GOT slot 0x64e22b8 (RELATIVE to 0x176d6c0), `IntoIter<TransactionSignedWire>::drop`
  0x1769c30, drop_in_place<Vec<TransactionSigned>> 0x176feb0, jemalloc malloc, memcpy, `handle_error`.
- 0x176bf90 (drop_in_place<EvmBlock>: header `extra_data` Bytes vtable drop, then a tail jump to
  drop_in_place<BlockBody> 0x176bde0) is the drop glue the same build emits; its one direct caller is 0x176b9fc, inside
  0x176b890.
- 0x176ecf0 is once_cell `OnceCell::initialize`'s inner closure (take the `FnOnce`, call `Header::hash_slow`
  through GOT 0x64df880, store `Some(hash)`). The target has one `initialize` (0x176eca0) shared by 0x176b890 and
  0x176cc20; the build has one as well only when both conversions force the hash through the same
  `CachedHeader::hash()` method, so this harness writes 0x176b890 with `b.header.hash()` (that
  body is not re-claimed or re-checked by this packet).
- Negative controls (same log; blocknode = 0x176cc20, txnode = 0x176ef00, size / diff lines; the log also prints
  blockdrop = 0x176bf90 for each control):
  `inline-reseal` (hash forced in `from_sealed_parts` itself) 599 B / 5 and 427 B / 0;
  `no-from-sealed-parts` 599 B / 11 and 427 B / 0; `nounwind-bytes-drop` (stand-in drops cannot unwind)
  539 B / 101 and 433 B / 3; `no-repr-c-block` 590 B / 20 and 427 B / 0; `system-alloc` 583 B / 8 and
  253 B / 108. `--cgu 1` and `--cgu 2` give 1075 B / 247 and 1061 B / 240 with txnode inlined into its caller;
  `--cgu 8` reproduces both bodies (0 / 0), like the default 16.
  No control changes the 0x176ecf0 closure (65 B / 0 everywhere): it fixes only its own body, not the source shape.

## Inferences
- Source shape of 0x176cc20: destructure the wire block, build `BlockBody { transactions:
  transactions.into_iter().map(Into::into).collect(), ommers, withdrawals }`, then
  `EvmBlock::from_sealed_parts(CachedHeader::new(header, hash), body)` where `from_sealed_parts` calls a
  by-value `reseal()` that forces `hash()` (`get_or_init` on the just-filled once_cell cell; the atomic load keeps
  the dead `initialize` branch) and seals the header again. The three distinct `panic_in_cleanup` pads show three
  unwind scopes (the conversion, `from_sealed_parts`, `reseal`), the shape of the reth
  `SealedBlock::from_sealed_parts` / `SealedHeader::split` pattern; the inline-reseal and no-from-sealed-parts
  controls lose them.
- 0x176ef00 is alloc `SpecFromIterNested::from_iter` (not in place: 0x130-byte source, 0x150-byte destination)
  monomorphised for the wire and node transaction types, with the cross-crate `From` left out of line (GOT call).
  It contains no first-party logic beyond that call and is not first-party evm credit. It is already
  registered as `node115-rust-alloc-storage-archive-value-ownership-176ef00` (`dependency: rust-alloc`, labelled
  as a storage archive collect); this packet registers no window for it and only adds the build evidence that its
  sole caller is the evm block conversion 0x176cc20.
- The transaction element drops (0x1768cd0, 0x176fa90) can unwind. With drops that cannot, LLVM removes landing
  pads (nounwind-bytes-drop control), so the stand-in transaction types carry a vtable-dropped `Bytes`.

## Unknowns and limits
- `harness/rethp` is a layout stand-in for the unvendored reth/alloy types, not their source: `Header` (0x300 B,
  `Bytes` with its vtable first at +0x40), `TransactionSigned` (0x150 B) and `TransactionSignedWire` (0x130 B) fix
  only the sizes, alignment and unwind behaviour these functions see. `CachedHeader`, `EvmBlock`,
  `from_sealed_parts` and `reseal` are model names; `EvmBlock` is pinned with `#[repr(C)]` as in the 0x176b890 packet.
- 0x176bf90 is compiler drop glue for the model layout; its window is tagged `dependency: rust-core` (component
  foundation), not first-party evm credit.
- 0x176ecf0 is once_cell code with the first-party closure inlined; its window is tagged `dependency:
  vendored-crates` (component foundation) like the other once_cell `initialize` closures. 0x176eca0 is already
  registered.
- New windows: 0x176ecf0 (vendored-crates), 0x176bf90 (rust-core) and 0x176cc20 (`node115-evm-block-node-176cc20`). 0x176ef00 is matched but already
  registered. The callees (0x176d6c0, 0x176eca0, 0x176bde0, 0x176c350,
  0x1769c30, 0x176feb0) and the GOT caller 0x41d5d90 are not claimed here.
- The harness also contains the 0x176b890 forward conversion (same crate layout); it is not re-claimed.

## Reproduce (offline, cargo +1.95.0; once_cell 1.21.4 and tikv-jemallocator 0.6.0 from the local cargo registry)

```
python3 -B research/work-items/RE-011-node115-evm-block-node-176cc20/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-block-node-176cc20/qualify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-block-node-176cc20/verify.py --control inline-reseal
python3 -m unittest tests.test_evm_block_node_176cc20_115
```
