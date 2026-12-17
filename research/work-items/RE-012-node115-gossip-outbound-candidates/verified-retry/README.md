# RE-012 #3927 • Verified child IPs on a live retry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tests ran on 9d3d8090c07c4a2f917f0c0b1bd55335d88df662. Refresh to
279c6620a4a5da6ac6a9a5d2af2c8c597ea6bcce left node-runtime, net-utils
and bincode-fork unchanged.

## Evidence

Change types: non-ui

Proof of change: The existing selector passes the new joined test in
`src/node-runtime/tests/gossip_candidates.rs`. Starting with a regular
override file, a failed root and a synthetic Peers payload, the test checks
which IP and chain reach the next connector. Both Mainnet and Testnet
exercise both shuffle outcomes at 64 and 65 distinct addresses.

Observations in [static.log](static.log) use linked ELF VAs in hex.
[Child status](../../RE-012-node115-gossip-child-status/) ties the two
fields to the Peers encoder. At 4fac987 the verified field uses value+8,
while connection_count uses value+0. [Normalization](../../RE-012-node115-peers-response-set/)
keeps the final row per key before 2dd2b3d tests the unique count.
At 5a866e9 the [live search](../) calls 5acbae0. The first and subsequent
tree selections compare value+8 to one, and the flat selections compare
row+10 to zero and take nonzero. Both load four-byte keys. After append
and wait, 5a86a77 returns to shuffle. The connector gets the popped IP
at +2c0 and the snapshot chain at +2ce via +2a7.

Inference for valid rows: the final verified bit alone determines inclusion.
Even a synthetic verified row with count zero survives. This establishes
no validator role or authentication. The Rust test uses a vector and map,
without native storage or socket emulation. Actual async polling and the
origin of a remote peer's verification claim remain outside this test.

Test results: [offline.log](offline.log) retains the harness output. The base
matched zero tests. An initial fixture used a space instead of T in the
timestamp and failed parsing. The negative control swapped the two final
flags (198.51.100.1 to true and 192.0.2.99 to false), leaving two candidates
but changing the selected address. Restoring the flags passed. All 13
candidate tests passed, including existing local loopback tests.

Runtime logs: [offline.log](offline.log) and [static.log](static.log).
Reproduce from the repository root, selecting the logged instructions from
the four unwind ranges. Only rebuilt Rust ran.

```bash
elf=artifacts/node/115/hl-node
sha256sum "$elf"
for pair in 4596d8:4596e0 451d50:451d60; do
  objdump -s --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$elf"
done
for pair in 4fac950:4faca69 2dd2980:2dd2bd7 5a82670:5a89535 5acbae0:5acbde6; do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$elf"
done
export CARGO_TARGET_DIR=$PWD/work/w1/build
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test gossip_candidates startup_retry_uses_verified_ips_on_the_selected_chain -- --exact
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test gossip_candidates
```
