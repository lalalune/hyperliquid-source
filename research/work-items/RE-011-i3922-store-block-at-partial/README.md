# RE-011 (issue 3922): node 115 evm_store.rs:488 block-at poll 0x2a0bf50 (PARTIAL)

- Component: evm-rpc (evm_rpc/src/evm_store.rs). Target: node 115 hl-node, SHA-256 a6e2897c...5301.
- FDE 0x2a0bf50..0x2a0c2ce (894 B), Location 0x6444ff8 (async-fn resume panics).
- Status: PARTIAL. Same length (894 = 894), 756 B raw-equal, NOT relocation-qualified.
  No byte window is registered. The identity gate is unchanged.
- Toolchain: rustc 1.95.0, release, ThinLTO, overflow checks, tikv-jemallocator 0.6.0.
  Captured binaries were not executed.

## Observations (binary)
- State byte at +0xf1: 0 start, 1 returned, 2 panicked, 3 suspended. Jump table at 0x6012a4.
- The upvar at +0x00 is a 16 B enum with 6 variants (jump table at 0x6012b4).
  Variants 0, 1 and 2 use the u64 at +0x18. Variant 3 uses 0. Variant 4 returns output tag 2 at once.
  Variant 5 uses its own payload at +0x08.
- The pointer at +0x10 points to a struct with Vec<u8> {cap, ptr, len} at +0x50, Arc at +0x68 and u8 at +0x70.
  The Vec is cloned (malloc + memcpy; handle_error on failure). The Arc is cloned (lock inc, abort on overflow).
- An inner future is built at +0x20 (0xc0 B): Vec at +0, Arc at +0x18, u8 at +0x20, u64 at +0x28, 17 B at +0xa8, state at +0xb9.
  It is polled through 0x2a191e0 (shared with 0x2a27285) and dropped through 0x29e6c90.
- Inner output (992 B): tags 0 and 1 are Ok and copied through. Tag 2 is Err(32 B).
  Its error is re-tagged into output tag 3, with byte 0x27 at +0x10 and the 32 B payload at +0x18.
  Inner tag 3 is Pending (output 4).
- Callers: 0x2a0b330, 0x2a0b970, 0x2a0c2d0, 0x2a0c920 (sibling evm_store polls) and 0x2a23d76.

## Inferences (from the clean-room rebuild that reproduces the layout and length)
- An async fn (store: &Store, tag: BlockTag, latest: u64, extra: Extra17) -> Result<Option<Block>, StoreErr>.
  BlockTag is {Latest, Finalized, Safe, Earliest, Pending, Number(u64)}.
  Pending returns Ok(None). Earliest uses 0. Number(n) uses n. The other tags use latest.
- It then awaits fetch(bytes.clone(), Handle{db: arc.clone(), flag}, n, extra).
  The result goes through .map(Some).map_err(StoreErr variant 0x27). The question-mark-plus-From form compiles identically.
- StoreErr is 16-byte aligned, with the variant-0x27 payload at +8. This is consistent with StoreErr96 in RE-011-i3922-async-rpc-polls.

## Remaining gap (unknown)
- All 138 differing bytes are relocation fields or one register-allocation choice in the final merge block.
  The target assigns (output+0x18, +0x20) to rax/rcx and (+0x08, +0x10) to r10/r9, and swaps their two spill slots.
  The candidate does the reverse.
- The LLVM IR of the candidate creates the merge phis in offset order (+8, +0x10, +0x18, ...).
  The target's choices suggest the +0x18 pieces come first. The source shape that causes this is unknown.
- These had no effect: E32 field shapes, bool vs u8, From/closure/question-mark forms, a helper resolver, u128 vs repr(align) alignment, Block payload shapes, codegen-units=1, converting Block per variant.

## Reproduce

    python3 research/work-items/RE-011-i3922-store-block-at-partial/verify.py

The harness is in harness/ (mybin holds the candidate; mylib and the extra crates are carried over unused from the i3922b harness).
Build it with cargo +1.95.0 rustc -p mybin --release --bin mybin -- -C save-temps.
The candidate symbol is mybin::get_block_at::{{closure}}.
