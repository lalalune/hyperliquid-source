# RE-010 #3925 vaults — signed share product at withdrawal

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Independent Rust change in
`src/vaults/src/lifecycle.rs` with existing Cargo.lock.

## Evidence

Change types: non-ui
Test results: 198 static oracle comparisons, 17 failures before and zero after. Debug and release each pass 1 unit and 15 integration tests.
Proof of change: for equity 2 and the largest finite double, the old follower cap was INT_MAX. The product overflows to infinity, so #115 selects zero. The same fraction at equity 1 saturates to INT_MAX. See before.log and after.log.
Runtime logs: offline suite.log and target.log. No captured executable ran.

Observed ELF VAs in target.log show RELATIVE slot 0x64eaae0 selecting the
0x44abfb0..0x44ac60e FDE. At 0x44ac37c the signed qword converts to f64
before multiplication by [r15]. The sign-cleared product above 0x7fefffffffffffff
branches at 0x44ac3b3 with xmm1 zero. Finite results use the bounds at
0x459808 and 0x459360 and the last in-range double at 0x458e50. No operand
sign check intervenes. The 20-byte equality branch selects the reserve
calculation using 0x459240 and the 100000000 floor. The two overflow
branches saturate and call the diagnostic slot. The signed minimum at
0x44ac53d followed by a positive clamp uses the first result of the
0x64e6d20 call. We isolate the share cap by assuming INT_MAX for that
external result. Leader and fraction are inferred roles from the dispatch packet.

## Reproduce

From root on Linux x86-64 with versions in target.log and after.log, run
the following on base (using this replay file) and on the change.

```bash
p=research/work-items/RE-010-node115-vault-withdrawal/signed-share-product
args=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
python3 -u "$p/replay.py"
cargo test "${args[@]}"
cargo test --release "${args[@]}"
b=artifacts/node/115/hl-node
readelf -WS "$b" | grep -E 'rodata|\.text '
readelf -wf "$b" | grep 'pc=00000000044abfb0'
readelf -Wr "$b" | grep -E '64e6d20 | 44abfb0$'
objdump -Mintel -d --start-address=0x44ac379 --stop-address=0x44ac5ff "$b"
```

Replay decodes selected operations and operands and independently calculates
the branch results in Python. It checks the finite threshold with a +1
mutation and covers NaN, infinity, negative and positive products. This is
a static arithmetic oracle, not a CPU trace. Synthetic negative weights
are arithmetic controls only. Reachability, diagnostics, lookup, external
base conversion, compiled identity and full gates remain open. No masks or
window registration. Next check the widths consumed in base conversion.
