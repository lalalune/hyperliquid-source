# RE-011 #3922 • trailing input in forwarded RPC responses

evm-rpc, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5d41e4e62a245c5e1556f195ff15a67741c88cb7. Extends the RE-016
postdecoder continuation and reuses the RE-014 JSON error position crate.

## Reproduce

From repository root on Linux x86-64 with the logged Rust, Python and
Capstone versions. Run the same probe with base source for the expected
before.log assertion failure. Only rebuilt Rust executes.

```sh
python3 -B research/work-items/RE-016-node115-raw-response-translation/trailing-position/check.py
cargo test --offline --locked --manifest-path src/node115-raw-response-translation/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-raw-response-translation/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: before.log shows 5040 missing positions. after.log shows zero mismatches and ten tests passing per profile.

Proof of change: The reader at ELF VA 0x1700bd0 stores the advanced cursor only on whitespace at 0x1700cc1. The other arm supplies tag 22 and the same reader to 0x16ffc80. That helper loads +40, increments a register and clamps to length before calling 0x5c56920. Its tail jump via RELATIVE slot 0x64e0b08 reaches 0x5c54800 with payload, line and column. The caller stores the returned pointer and failure sentinel at 0x1700d18. Rust now returns TrailingError22 with cursor and both coordinates in place of BeforeTrailingError22. The peek stays in bounds because this branch has a current byte.

Runtime logs: Both logs include indexed FDE bounds, selected instructions and the two prior verifier replays. The independent forward count uses LF and byte columns on the selected RE-014 CPU path. Five prefixes and four whitespace runs cover all 252 rejected bytes, including high bytes, with a following LF to detect overshoot. Omitting the peek loses one column in every case. Moving the slot eight bytes fails the constructor check.

## Limits

Only active logical fields are inferred. No wrapper allocation, inactive payload bytes, destruction, full decoding, CPU dispatch equivalence, byte comparison, masks, registration or gate claimed. Next trace initial reader admission at 0x1707010.
