# RE-009 #3923 ABCI post-apply history routing

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 19cb11710ccd003864c97c0d146a768cb12c31f0. Independent MIT Rust in
src/node115-abci/src/{apply_block_115,engine}.rs. Existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: the logical engine used flat maps and the apply model
required a post-apply hook with no route to the physical history writers.
ApplyBlockEngine115::post_apply_history now shares the selector with
AbciEngine and invokes the dual-representation writers. The packet
runs an empty synthetic block through apply_block_115 using this hook,
pruning with different watermarks before writing at the post-end height.
The existing hook interface remains available for externally supplied
outputs. No change to the logical engine's flat storage.

ELF VAs in target.log. At 0x5a05fc9 and 0x5a077e1 the apply bodies
call 0x5a07ec0 and 0x5a08720. Both load R15 from state +0x28.
The multiply, rotate and unsigned comparison identify fixed heights.
Freeze lives at +0x10e8 or +0x1c58. A fixed height bypasses the first
past-freeze check before mode 2 can exit. The non-checkpoint division
uses +0x39c8 or +0x4538. Zero maps to a plan error in Rust.

The selector calls 0x548dad0 or 0x548d8c0 with destination RSP+0x130.
At 0x5a07fe5 and 0x5a08845 it passes this buffer to 0x5a03fa0 with
RDI=engine+0x400, RSI=height. Thus the logical engine's raw state
digest goes into the apply model's digest_history. The BPL test
gates the remaining work. The result of 0x452aab0 at RSP+0x180
goes to 0x5a046f0 at 0x5a08267 and 0x5a08ac7 after 0x5942b40.
This linked digest goes into raw_history at engine+0x3e0.
See sibling checkpoint-return for both return paths.

## Implementation and comparison

Compared both complete publisher FDEs, 437 instructions each.
1,756/1,868 raw bytes agree. Every byte outside the 55 four-byte
call displacements agrees (1,648/1,648). Nine direct calls have the
same destination and one indirect call has the same slot. The 43
paired cursor calls resolve to 0x4e2a530 and 0x4e2a4e0. These complete
22-instruction FDEs agree on 72/74 raw bytes and 70/70 outside the
JNE displacement at +5. Both tail branches resolve to 0x514dc20.
The remaining two distinct callee pairs are insert and split. In
particular +0x400 reaches 0x4de5ad0 and +0x3e0 reaches 0x4de4a60,
consistent with the apply pruning paths. These are target-to-target
comparisons. No independent compiled Rust byte credit requested.

## Reproduce

Linux x86-64, Python 3.12.3, GNU readelf 2.42. From repository root:

    d=research/work-items/RE-009-i3923-apply-block-emulation-115
    bash "$d/selector-history/replay.sh"
    bash "$d/checkpoint-return/replay.sh"
    cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test apply_block_emulation_115 --test eob_root_selector_115
    (cd "$d/selector-history" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Runtime logs and test results in checks.log. Compare the Rust plan,
callbacks, both maps and returned record with the instruction-derived
predicate over 5,616 cases including replay precedence, zero interval,
high-bit heights, replacements and retention. Invalid leaf counts
on each map test callback suppression and preservation of the earlier
write. These are adapter errors outside the valid native input domain.
The differential uses synthetic helper results. It does not establish
serialization, storage ownership, EVM effects, unwind behavior, helper
identity, relocation closure or complete replay. No captured execution,
registry request or gate change. Next trace the inputs and output of
the checkpoint serializer before the linked digest call.
