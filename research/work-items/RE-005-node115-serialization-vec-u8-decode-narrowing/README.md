RE-005: narrowing node #115 0x232bd60, bincode_fork decode_vec_with::<u8> (partial, no byte credit)
=================================================================================================

- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Window: FDE 0x232bd60..0x232be87 (295 B). It is not in research/byte-windows.json and this packet does not
  register it. It is one of the unregistered callers listed by RE-005-node115-serialization-caller-frontier.
- Component: serialization (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc/cargo 1.95.0, release profile opt-level 3, lto thin, overflow-checks, tikv-jemallocator
  0.6.0 global allocator (harness/, Cargo.lock from RE-005-node115-bincode-fork-cgu-reloc-placements).

Observations (offline.log, records.json)
----------------------------------------
- #115 0x232bd60 calls u64::decode (0x2cd7ac0), then, if config.limit is Some, adds len to bytes_read
  (LimitExceeded = tag 2 on overflow or over the limit, limit loaded before the store); returns tag 1
  (InvalidBytesLength) when len > reader remaining; calloc(1, len) through the GOT; reloads the remaining
  length after the allocation and keeps an UnexpectedEnd (tag 0) branch with sdallocx; memcpy; Ok (niche tag 0x12).
  The caller 0x2e37230 passes u8::decode (0x232b1b0) in rdx, which 0x232bd60 never reads.
- harness/ models this as decode_vec_with::<u8, DecoderImpl<SliceReader, Configuration>> with a TypeId u8 fast path.
  Built with codegen-units 16 (decode_vec_with in module vecmod, u64::decode in another CGU) the normalized
  instruction stream differs from #115 in 3 hunks / 23 lines: (1) #115 places the epilogue right after the
  InvalidBytesLength store, the rebuild puts it last; (2) #115 repeats mov rax,r14 / sub rax,rbp / ja on the
  len == 0 path, the rebuild does not. Every other instruction matches in order, registers and stack offsets
  (branch targets and RIP displacements are not compared). Rebuilt 293 B vs 295 B.
- Control: the same sources with codegen-units 1 (u64::decode in the same module) give 9 hunks / 85 lines: no
  reload of the remaining length after calloc and no UnexpectedEnd branch.
- Second copy: #115 has another 249-B decode_vec_with::<u8> copy at 0x5824b60 (also unregistered), in the CGU 2
  range next to the u64::decode copy 0x5821250. The codegen-units 1 rebuild (249 B) differs from it in 2 hunks /
  10 lines only: the 5-instruction capacity-overflow block (xor r13d,r13d; mov rdi,r13; mov rsi,r15; call
  handle_error) is placed inline after test/jns in #115 and at the end (js) in the rebuild. The codegen-units 16
  rebuild gives 13 hunks / 52 lines against it. So both #115 copies come from one source shape and differ by
  whether u64::decode was visible to the optimizer; what remains in both is block placement only.

Inferences and unknowns
-----------------------
- Inference: #115's reload after calloc comes from u64::decode being opaque (another CGU), so LLVM cannot
  prove the decoder pointer is not captured. The control supports this; it is not proven for #115 itself.
- Inference: the fast-path source shape (claim, pre-check, vec![0u8; len], read) is reconstructed from the
  binary; the fork's real names and the TypeId test are unknown.
- Unknown: why #115 keeps the len == 0 recheck and the separate epilogue. Unlogged scratch tries that did not
  change the residual: pre-check written with less-than, via peek_read, or before the claim; Vec::resize
  instead of vec!; an unty-style type_equal instead of TypeId; a concrete (non-generic) fork with the same body.
- Next: find what sets block placement (both residuals). Then the caller 0x2e37230 (struct of [u8; 32] + Arc<Vec<u8>>, Arc at +0x20) has frame 0x88 in #115 and
  0x58..0x78 in scratch rebuilds.

Reproduce
---------
    python3 research/work-items/RE-005-node115-serialization-vec-u8-decode-narrowing/rebuild.py --rebuild
    python3 -m unittest tests/test_serialization_vec_u8_decode_narrowing_115.py
