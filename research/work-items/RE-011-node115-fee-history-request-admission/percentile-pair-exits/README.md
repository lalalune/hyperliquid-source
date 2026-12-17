# RE-011 #3922 • eth_feeHistory pair exits

Component evm-rpc, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Independent Rust in
src/evm-rpc/src/fee_history.rs and tests/integration.rs, unchanged crate lock.

## Reproduce

From the root on Linux x86-64, using the logged rustc 1.95.0, Python and Capstone versions

```sh
python3 -B research/work-items/RE-011-node115-fee-history-request-admission/percentile-pair-exits/check.py
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
```

Run the same packet against the base for the expected assertion failure.
Only the built source probe runs. Paths in logs shortened to repository root.

## Evidence

Change types: non-ui

Test results: before.log has 94/404 disagreements, after.log has 0/404 and all 15 tests passing. Both logs include the original ELF VA instructions and bytes from the indexed FDE [0x2a1fd20,0x2a21c6d).

Proof of change: For positive counts with rewards present, 0x2a1fe85 enters 0x2a2004c. After the unsigned length limit of 100, 0x2a20094 branches back to count capping at 0x2a1fe8b when fewer than two doubles remain. The loop rejects a left operand above the double at 0x459498 or above its successor, via tag 23. Thus [101] and [100,101] continue while [101,101] fails. The old extra final check rejected both valid examples. Unordered comparisons set CF and ZF so JA falls through and JBE continues. Nonfinite probes cover decoded doubles only, outside JSON input. The parent packet covers the request and error joins.

Runtime logs: before.log and after.log include the static flags model against the Rust probe over all length 0–3 combinations of seven values plus four cap cases. Mutating each of the four decoded branch conditions changes at least two decisions.

## Limits

No captured code execution, byte comparison, masks, registration or gate request. The model assumes ordinary masked floating exceptions and valid slices. Full handler identity, unwinding, storage and populated responses remain open. Next trace historical row collection after range resolution.
