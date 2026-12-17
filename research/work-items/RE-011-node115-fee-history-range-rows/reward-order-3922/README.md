# RE-011 #3922 · A missing height takes priority over reward underflow

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The handler at `4f3d9c94c2b628f4a1cec7c379c148f1687e2090` is unchanged.
The new regression in `src/evm-rpc/tests/fee_history_handler.rs` checks
the order of a missing height and a reward failure in a stored block.

The [range vectors](../vectors.tsv) give tag 9 for `gap-newest` (heights 8
and 9 for a three-block request ending at 10). The [ELF virtual addresses
and original bytes](static.log) show the reader's check at 0x2a0b0ec and
the future's at 0x2a205d0. Both checks precede entry to the per-block
body at 0x2a20b22. The [admission verifier](../../RE-011-node115-fee-history-request-admission/verify.py)
binds tag 9 to code -32602 and message `invalid block range`.

The fixture gives block 8 the cumulative gas sequence 4, 3, 9 from
[underflow-1](../../RE-011-node115-fee-history-reward-emulation/vectors.tsv).
It uses synthetic single-price transactions. With height 10 restored,
the call at 0x2a20e11 can reach the checked subtraction at 0x23557a2.
The second receipt takes the borrow branch to 0x235589d and the panic
call at 0x23558a4. The Rust control checks its local -32603 mapping.
The node's response to a panic remains unknown. This combines two
established paths without executing the node or claiming byte identity.

[Moving the check after the loop](control.diff) leaves all nine earlier
handler tests passing. Only the [new test fails](control.log), catching
-32603 in place of -32602. Restoring the handler passes [10 handler
tests](handler.log) and [61 crate tests](suite.log). No operand masks.

## Offline replay

Run from the root of a disposable copy containing the new test.
The first Cargo run should exit 101. Restore the handler before
the remaining two runs.

```bash
elf=artifacts/node/115/hl-node
uname -sm
sha256sum "$elf" src/evm-rpc/{src/handlers.rs,tests/fee_history_handler.rs}
rustc -V
cargo -V
objdump --version | sed -n '1p'
python3 -B research/work-items/RE-011-node115-fee-history-request-admission/verify.py
for span in 2a0b0ec:2a0b0f8 2a0b12a:2a0b12d 2a205d0:2a205e5 2a206ba:2a206bd 2a20659:2a2065e 2a20e11:2a20e16 2355795:23557ab 235589d:23558ac; do
    objdump -d -M intel --insn-width=16 --start-address=0x${span%:*} \
        --stop-address=0x${span#*:} "$elf" | grep -E '^ +[a-f0-9]+:'
done
export CARGO_TARGET_DIR="$PWD/target" CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
wi=research/work-items/RE-011-node115-fee-history-range-rows/reward-order-3922
patch -p1 < "$wi/control.diff"
cargo test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler
patch -R -p1 < "$wi/control.diff"
cargo test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler
cargo test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml
```
