RE-011 (issue 3922): node 115 evm_store.rs:225 block transaction-count future 0x2a0c2d0 (relocation-qualified match)

- Component: evm-rpc (evm_rpc/src/evm_store.rs). Target: node 115 hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Window: .eh_frame FDE 0x2a0c2d0..0x2a0c919 (1609 B). Status: MATCH, relocation-qualified.
  The rebuilt body has the same length, 1465 B are raw-equal, and the other 144 B are the 36 relocation fields (0 non-relocation differences).
- Toolchain: rustc 1.95.0, release, opt-level 3, ThinLTO, codegen-units 16, overflow checks, tikv-jemallocator 0.6.0, bytes 1.11.1.
  Captured binaries were not executed. No target bytes are copied into the source; bodies.bin is the object code that the harness build produces.
- New first-party evm-rpc credit: 1 window, 1609 B. The window was unregistered before this packet (no overlap in the registry).

Observations (binary)
- The function references Location 0x6445028 = evm_rpc/src/evm_store.rs:225:31 (async-fn resume panics). Its file pointer is bound by R_X86_64_RELATIVE in .rela.dyn.
- Direct callers: 0x2a2901c and 0x2a2954b. They sit inside the evm_rpc.rs:308 and evm_rpc.rs:317 Option<U256> handler polls (0x2a28c80, 0x2a29310), which RE-011-i3922-async-rpc-polls registered.
- State byte at +0x129; a 4-entry jump table at 0x6012cc.
  The get_block_at future (0x2a0bf50, evm_store.rs:488) is built at +0x20 and polled by a direct call, with its state at +0x111.
- Inner output tags: 4 Pending, 3 Err (StoreErr, passed through unchanged), 2 Ok(None), 0 and 1 Ok(Some(block)).
- Output: Result<Option<[u64; 4]>, StoreErr>, where Ok is tag 0x28 at +0.
  Some(v) writes 1 at +8, the u64 body.transactions.len at +0x10 and zeros at +0x18..+0x30.
- Some path:
  - The whole 992 B Option<Block> is first stored to a stack slot.
  - Then the first 0x378 B (the block proper) is copied out.
  - The rest is dropped in this order: Vec of 0x28 B elements (+0x378, per-element 0x2310540), Vec of 0x120 B elements (+0x390, 0x2327e80), and a 0x20 B tail enum (+0x3a8, inlined: BTreeMap IntoIter drop 0x24812e0, or VecDeque as_slices plus two calls of the slice drop 0x24af750).
  - Then the block's header Bytes (vtable drop at +0x40) and its body (0x29e67d0, at +0x330) are dropped.
  - On unwind while the rest is being dropped, the copied-out block is dropped through 0x29ed650.
- 0x29e67d0 drops {Vec<0x150 B>, Vec<0x300 B each with Bytes at +0x40>, Option<Vec<0x30 B>>} (transactions, ommer headers, withdrawals shape). The u64 the function returns is that body's first Vec len (+0x340 = body +0x10).
- Tail type tree, read from the out-of-line callees:
  - 0x24812e0 iterates a BTreeMap whose keys need no drop, with 0x20 B values. Each value is a cap-niche enum: Map (IntoIter drop 0x2483990) or VecDeque of 0x58 B elements (slice drop 0x24abca0).
  - 0x24af750 iterates 0x38 B elements: 0x18 B without drop, then the same 0x20 B enum.
  - 0x2483990 iterates a BTreeMap with 0x28 B entries holding a Bytes at +0, and 0x30 B entries holding a tag word plus a Bytes when tag == 0.

Inferences (from the clean-room rebuild that matches)
- Source shape:
    async fn block_tx_count(store, tag, latest, extra) -> Result<Option<U256>, StoreErr> {
        let Some(Block { header, .. }) = get_block_at(store, tag, latest, extra).await? else { return Ok(None) };
        Ok(Some(U256::from(header.body.transactions.len())))
    }
  The struct pattern on the temporary explains the order: the unused fields are dropped at the end of the let statement while the header binding is live (hence the unwind drop of the header).
  let-else with into_header(), Option::map and match forms all compile differently (see Variants).
- Names (Block, header, body.transactions, U256, get_block_at, StoreErr) are descriptive. Only layouts, drop shapes and call edges are proven by the bytes.
- The tail element types must be heavy enough that LLVM keeps the IntoIter and slice drops out of line. With the earlier flat stand-in types (String/Vec<u8>) the BTreeMap and VecDeque Drop impls stay out of line instead (variant flat_tail_types).
- bytes must be 1.11.1. Under 1.12.2 the inlined header Bytes vtable drop differs (variant bytes_1_12_2). This is the same census pin as RE-011-i3922-forwarder-response-drops.

Variants (variants.py, outputs in offline.log)
- final: 1609 B, raw_equal 1465, 0 non-relocation diffs, qualified.
- let_else_into_header: 1612 B (length differs). question_map_into_header: 1756 B. map_pattern_closure: 1804 B.
- match_some_pattern: 1609 B but 692 non-relocation diffs.
- flat_tail_types: 1385 B.
- bytes_1_12_2: 1609 B with 7 non-relocation diffs (not qualified).

Relocations (records.json relocation_map)
- 36 fields name 18 candidate symbols, which decode to 18 distinct #115 destinations, one to one.
  They include get_block_at -> 0x2a0bf50, the Location -> 0x6445028, memcpy -> GOT 0x64df508, sdallocx -> GOT 0x64df4a0, the fetch future drop -> 0x29e6c90, Tail drop -> 0x29e8d50, ABlock drop -> 0x29ed650 and ABody drop -> 0x29e67d0.
- The 4 jump-table entries at 0x6012cc land on the same function offsets as the candidate's .rodata PC32 entries (0x2e, 0x50e, 0x501, 0xa2).

Unknowns / not claimed
- Callee bodies (get_block_at 0x2a0bf50, the drops above) are not claimed here. 0x2a0bf50 stays PARTIAL (RE-011-i3922-store-block-at-partial).
- The real names and the full field lists of the block, header, body and tail types.
- The identity gate is unchanged.

Reproduce
    python3 research/work-items/RE-011-i3922-store-block-tx-count/verify.py             (offline self-test)
    python3 research/work-items/RE-011-i3922-store-block-tx-count/verify.py --rebuild   (needs cargo +1.95.0 and the offline crate cache)
    python3 research/work-items/RE-011-i3922-store-block-tx-count/variants.py           (negative variants)
offline.log holds the commands and outputs.
