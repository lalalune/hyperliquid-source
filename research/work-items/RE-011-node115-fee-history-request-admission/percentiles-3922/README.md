# RE-012 #3922 — Percentile admission through the in-memory handler

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `89d0e0cd3ba0d8986f6106200c5cb39eb0a3397a`. Before and probe ran at
`28b1815b1cf7764cb3b69294204f7df444ad7c3c` with identical evm-rpc sources.
Review #11149 `7adac285933c50483f273e3400e0e67514ae64f7` was read only.

## Static observations

ELF VAs in static.log confirm the branches in RE-011-evm-fee-history-115/branches.tsv.
After the length cap of 100, 0x2a20090 exits for zero or one remaining.
The two UCOMISD instructions reject a left value above 100 (0x459498)
or above its successor. The loop advances one double and decrements the
length. A trailing 101 therefore passes until another value follows it.
The extra final check in the review would change that result.

For one block, the option sentinel at 0x2a20d19 distinguishes absent from
present rewards. Using the selection model in RE-011-node115-fee-history-reward-emulation,
fees 1 and 2 with cumulative gas 50 and 100 give threshold 50 at the first
row and 101 beyond the total. The two stops at 0x2a21070 and 0x2a21075
select the first and last rows respectively. The new test checks the
serialized rows, including an empty vector, and isolates both failures
on the second pair. This exercises the handler beyond the existing slice tests.

## Zero block count discrepancy

0x2a1fe6b jumps to 0x2a1ff90 before the option check. The empty result
has no reward vector (see parent admission packet). In probe.log the
evm-rpc handler instead emits an empty reward field for accepted vectors
and rejects both invalid pairs. The boolean control fails during decoding
as expected. The probe prints observations only. The separate hl-node
admission path already covers zero. A follow-up in handlers.rs should
return the default result after typed decoding and before semantic
validation when count is zero. That file was outside this test assignment.
No captured execution, network, byte identity or gate claim.

## Reproduction

Logs omit trailing whitespace and final blank lines. No operands are masked.

From the repository root, static.log uses these commands.

```bash
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
objdump -s --start-address=0x459498 --stop-address=0x4594a0 "$elf"
for pair in 2a1fe68:2a1fe8b 2a1ff90:2a20002 2a2004c:2a200b4 2a20d0f:2a20d26 2a20ff8:2a2100e 2a21070:2a210a6; do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$elf"
done
```

The pinned toolchain was unavailable and rustup could not write its
temporary directory. Installed stable Cargo and rustc 1.97.1 ran offline.
The first command after export produced before.log (4 passed) and
after.log (5 passed). The second produced related.log (16 passed).

```bash
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/fee3922/target
cargo test -q --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler
cargo test -q --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test integration --test fee_history_native --test fee_history_result --test fee_history_block_native
```

For probe.log temporarily append this block to the changed
`src/evm-rpc/tests/fee_history_handler.rs` in a disposable checkout.
Run the handler command with `zero_count_probe -- --nocapture` appended.

```rust

#[test]
fn zero_count_probe() {
    for values in ["[]", "[101]", "[50,101,102]", "[50,100,99]", "[false]"] {
        let backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        let response = fee_history(backend, &format!(r#"[0,"latest",{values}]"#));
        println!("{values} -> {response}");
    }
}
```
