# RE-011 · #19174 BlockId object hash reader

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Offline integration of PR #19176 at d262876d4372297b6b3dfbdb96dec10ad97caf57
on b57f47d552244adac1a0e984eabad06b1e288dc0. The handler and both
existing source pins changed after the PR base. The seven-line handler
diff applied to this checkout and both manifests were rechecked using
the resulting source. The receipt-lookup path is unchanged.

## Target evidence

The BlockId object reader at 0x26e32c0 calls 0x298e150 at 0x26e3776 for
the blockHash field. At 0x298e285 its array branch calls 0x26944d0.
That routine reads 32 bytes and probes for another at 0x2694568. A
successful extra byte rejects the length. A failed byte read still
requires the closing delimiter at the check called from 0x298e2b1.
The adjacent probe-cursor replay records how the integer 256 advances
the cursor while a nested array or map leaves its opener unread.

Use the single-hash reader in decode_block_id. Keep the BlockId object
shape and boolean checks. The added test exercises eight forms on seven
request paths including duplicate keys and conflicting selectors.

## Offline reproduction

Use the locked workspace on Linux with Rust 1.95.0. From the root run

~~~sh
q=research/work-items/RE-011-i3922-evm-rpc-ownership-hash-value/probe-cursor
python3 -B "$q/replay.py" | diff -u "$q/target.log" -
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test block_id_object_array_hash
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --no-fail-fast
~~~

For the negative control, use the base above and only the PR test file.
The valid array case failed before the change and both PR tests passed
afterwards. With the additional cursor test, all three focused tests and
all 189 crate tests passed. The excerpts in offline.log include the stale
byte catalogue seen on this checkout. The change adds no comparison window
or acceptance claim. Only parsing and the existing in-memory RPC behavior
were checked. Whole-node responses and error wording remain open.
