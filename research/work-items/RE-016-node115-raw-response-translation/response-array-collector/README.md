# RE-011 #3922 • arrays in forwarded EVM JSON-RPC responses

Component evm-rpc. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 04e65959f62e4ed11bf37928ca7d6cd9497ef18b stopped at every array.
The collector now returns ordered recursive elements and advances past
the inner bracket. The old object probe rejects unexpected array fixtures.

## Reproduce

From repository root, using the Python, Capstone and Rust versions in
offline.log. Static ELF reads and offline rebuilt code only.

```sh
s=src/node115-raw-response-translation
e=research/work-items/RE-016-node115-raw-response-translation
python3 -Bu $e/response-array-collector/check.py
python3 -Bu $e/response-object-collector/check.py
for opt in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $opt -q; done
cargo clippy --offline --locked --all-targets --manifest-path $s/Cargo.toml -- -D warnings
sha256sum artifacts/node/115/hl-node $s/{*.rs,Cargo.lock}
```

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x17072d2 calls the value reader. Its '[' jump
table entry at 0x47e35c points to 0x1706293. After depth decrement
and opener consumption, the loop calls 0x1705620 then recursively
0x17061f0. Error tag 22 bypasses the two 16-byte stores at stride 32.
Exhaustion jumps to 0x17069ba, forms tag 20 and restores depth.
0x1700b89 consumes the closing bracket. Rust collect.rs shares item
dispatch with maps and preserves the pending outer brace.

Runtime logs: offline.log includes indexed FDE bounds, focused bytes,
and results. The lookahead mask accepts HT/LF/CR/space. EOF before
separator gives 2, missing comma 7, EOF after comma 5 and trailing
comma 21. Expected rows are constructed from elements and instruction
operands, including all 250 invalid separator bytes with two paddings.
The initial oracle wrongly accepted 126 enclosing arrays plus [] inside
a map. This totals 128 and is retained as a code 24 rejection.

Test results: 3,745 comparisons passed. Changing the array tag breaks
3,235 and three error mutations break two each. Object replay passed
2,451 cases. Both profiles passed 18 tests and Clippy passed.

No compiled comparisons, masks, registration or gate proposal. Allocation
and cleanup calls remain open. Errors stop before formatting. Next trace
the decimal path into 0x1700040 before response selection.
