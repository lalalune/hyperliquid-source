# RE-011 · #19233 Log filter block hash reader

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
PR #19236 at 18dc8c310fbd82804f485d1774692a50119bbd36 applied to
40424643cc86952f4562ce63590573c95ee25cf4 after the BlockId integration.
Both manifests pin the tested handler. The earlier BlockId change
and other intervening updates remain intact.

## Target evidence

The filter visitor at 0x26e6df0..0x26e9c27 reaches the blockHash
reader at 0x22ac4a0 via the call at 0x26e7286. The call at 0x22ac58e
reaches 0x298e150. This is the same reader used in the BlockId
experiment. The array branch at 0x298e285 calls 0x26944d0, which
probes for another byte at 0x2694568. Closure is checked via 0x298e2b1.
See the sibling probe-cursor replay for cursor advancement and controls.

An existing hash expressed as 32 bytes must select the same fixture log
as its hex form. An unknown valid hash takes the block-not-found branch.
A 33rd valid byte fails. The integer 256 in that position advances the
cursor while failing byte conversion, so closure succeeds when the array
ends there. A nested container or another element prevents closure.
Both fromBlock and toBlock remain incompatible with a block hash.

## Offline reproduction

Use the locked workspace on Linux with Rust 1.95.0. From the root run

~~~sh
q=research/work-items/RE-011-i3922-evm-rpc-ownership-hash-value/probe-cursor
python3 -B "$q/replay.py" | diff -u "$q/target.log" -
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test get_logs_block_hash_array
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --no-fail-fast
~~~

The initial control revision was c59d2f4e1edcbf3739794625ed035b3c77adf897.
Its RPC tree and the two manifest inputs are identical to the base above.
For the negative control apply only the PR test to the control revision.
That test failed before the handler change and passed afterwards.
The final run includes the separate cursor and bound checks. Both
focused tests passed. The full crate run passed all 195 tests on both
revisions. The first repository check found a stale gas-auction digest.
After e9076e2571 updated that digest, the repository check passed on
the second revision with these same four RPC files. The log contains
the corresponding function calls and catalogue outcome. The observed
scope is request parsing and deterministic in-memory lookup. No
captured execution, consensus behavior, new byte coverage or module
gate is claimed.
