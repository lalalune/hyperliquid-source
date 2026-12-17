# RE-012 #3927 · First bootstrap range after an NV reconnect

Node runtime, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base for the initial test filter was `cd9628b8f62e20019b5b5969c2f11e33c5a5b672`.
The test and controls ran on `5b33415148ca7ace8966a8210e4de875dcdbfe0b`.
The runtime and parent fixtures remained unchanged between those revisions.
Review ref `7adac285933c50483f273e3400e0e67514ae64f7` was read with git show only.

## Evidence

Change types: non-ui

Proof of change: Main already clears the pending rows on a new greeting.
The table test starts a fresh stream per case. The new test in
`src/node-runtime/tests/nv_bootstrap.rs` advances a single stream from 41
to 42 using body 0, then buffers row 1 of body 2, whose successor is 46.
On reconnect the live row 2 of body 2 must query 43 through 46 inclusive.
The simulated refusal must return both bounds without a second publication.

[Static excerpts](static.txt) use linked ELF VAs. The delivery path computes
the successor at 5a8197e and stores it at +110 hex at 5a81a48. See the
[delivery packet](../../RE-012-node115-gossip-nv-delivery/) for the send
boundary. The greeting clears +10 hex at 5a860fa. The block arm saves
the stream pointer at +208 hex and reloads it at 5a87557. At 5a87613
the count gates replacement of the +110 value by the last pair's successor.
The zero path jumps directly to 5a8765f. The parent comparison at 5a87fc0
takes the gap path for a greater parent. 5a88165 increments the saved
baseline with saturation. 5a88391 checks the span and 5a83026 caps the
end at the lesser of the target and first plus 99. This implies 43..=46
for these fixtures. The parent packet establishes the field meanings.

Test results: [Before](before.txt) the exact filter selected zero tests.
[After](after.txt) the new case and both existing table tests passed.
[Omitting the clear](retain.txt) bypassed the required query.
[Restoring startup round 41](reset.txt) requested 42..=46.
Both temporary mutations were reverted. Only test code changed.

Runtime logs: Raw Rust test stdout is linked above. The pinned 1.95 toolchain
was unavailable on this worker. Installed stable 1.97.1 ran offline with
the existing lock. No target execution, sockets, PR execution or byte masks.
Signature recovery uses the existing fixture double. Async scheduling and
full worker integration remain open. No compiled equivalence or gate claim.

## PR scope

The review ref has identical peer_sync/nv.rs. Its reconnect adapter needs
poll_payload, accept_with and request, absent on main. Refresh needs the
execution publisher, computed IP view and replay schedule. Stake needs
HomeNodeState::execution_keys. These files cannot be transplanted alone.
The test helpers overlap PR fixture setup and should be shared on integration.
The stake multiply and overflow branch at 422529c agree with the proposed
scaling step. The adjustment also branches on count >= 4 at 422540d.
The PR assumes at least four distinct execution keys. The refresh call
at 4dfe88e tests AL before branching. This alone cannot validate lock
lifetimes. Next check the connected worker's delay and receiver drop order
when its dependencies are integrated.

## Reproduce from repository root

Run the exact filter on the base and again with the test. For each negative
control separately, omit `self.unconfirmed.clear();` in NvStream::start_session
or insert `self.last_send_round = 41;` immediately after it in peer_sync/nv.rs.
Restore the source after each run. The table tests use no sockets.

```bash
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/w5/build
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test nv_bootstrap reconnect_requeries_from_last_publication -- --exact
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test nv_bootstrap replay_gap_resumes_each_row_and_checks_the_actual_receiver -- --exact
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test nv_stream
make index fde-index
bin=artifacts/node/115/hl-node
sha256sum "$bin" src/node-runtime/Cargo.lock research/work-items/RE-012-node115-gossip-nv-bootstrap/bodies.tsv
objdump --version | head -1
rustc -V
cargo -V
grep -E '^0x(5a82670|5a81650|4224b30|4dfe6d0)\b' work/index/node-115-fde.tsv
slice() {
    objdump -d -Mintel --insn-width=16 --start-address=0x"$1" --stop-address=0x"$2" "$bin" | grep '^ '
}
slice 5a81964 5a81989
slice 5a81a41 5a81a4b
slice 5a860f2 5a86107
slice 5a87523 5a87565
slice 5a875d8 5a8766c
slice 5a87fbd 5a87fca
slice 5a88165 5a8819d
slice 5a881e0 5a881ee
slice 5a88206 5a88214
slice 5a88391 5a883c4
slice 5a83026 5a83054
slice 422529c 42252aa
slice 4225403 4225417
slice 4dfe88e 4dfe89b
```
