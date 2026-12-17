# RE-012 #3927 From listener suspension to non-validator roots

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 93a280804388d6d066e0bcbdc3ea7c6c886310d5. Independent MIT Rust in
src/hl-node/src/cli.rs and tests/nonvalidator_startup.rs.

## Evidence

Change types: non-ui

Proof of change: the parsed command previously stopped at listener
preparation. The new async continuation takes an injected bind operation,
retains the listener and policy, and selects roots only after readiness.
The offline tests use tokens and a manually polled future. Ordinary main
still stops before opening sockets.

Linked ELF VAs, FDE hashes, offsets and instructions in trace.log.
At 2aebe02 output dword 2 branches to 2aeca04 and returns via 2af023a
with state 4. The other arm copies the listener into +170. On the selected
success path 2aebedb loads the artifact from +168, increments its count,
and 2aec125 passes it at +1740. The previous first-listener trace binds
+72 to the chain. Extending the parent tracker gives +1748 for the
chain and +1740 for the policy at RSI+20/+18 (hex). Six independent
move omissions break those observations. The parent verifier separately
checks the mode carry and read-only setter use.

Mode 2 stores signed minimum at the child base +28 and the policy at
+40. Child +1101 gets the chain, retained by the mask and OR from
4559b0 and 454a60 at byte 1. The low byte of ESI at 2af467e therefore
selects this chain. The vector passes via child +28 and stack +a60
to RDX at 2af46b4. Slot 64e74d0 resolves to 5644fd0. NEG of signed
minimum overflows, skipping JNO to the explicit-vector path. This binds
None in Rust. Replayed RE-012-node115-gossip-startup-roots target
checks cover the table at 9287b4, file arm and success tag 44 hex.
Tests freeze little-endian octets from 5645b34 and 5645b5b and the
Mainnet missing-file case. A malformed file while pending becomes valid
before resume. Malformed and wrong-chain files after readiness fail.

## Reproduce

From repo root using the committed lock and versions in tests.log.
For the negative build, apply only the new tests to the base and run
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test nonvalidator_startup.
The first three errors in before.log are the missing method. The last
is an intermediate test teardown borrow error fixed by borrowing the path.

    r=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    python3 -B "$r/verify.py"
    python3 -B "$r/first-listener/trace.py" | diff - "$r/first-listener/trace.log"
    python3 -B "$r/listener-to-roots/trace.py" | diff - "$r/listener-to-roots/trace.log"
    for t in src/hl-node/target /tmp/node2; do
     cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --target-dir "$t" --test nonvalidator_startup --test gossip_override --test cli_and_workspace --test pending_child --test root_chain
    done
    for t in src/hl-node/target /tmp/node2; do python3 "$r/first-listener/check.py" "$t/debug/hl-node" | diff - "$r/first-listener/after.log"; done

## Results and limitations

Runtime logs: trace.log, before.log, filtered tests.log.
Test results: 15 tests per build, six missed-transfer controls, parent
10 controls and four earlier offline command outcomes per build.
make verify passed, catalogue-check reports shared README.md drift.

Projection assumes successful intervening setup, helper preservation,
ordinary reference counts and successful listener completion. It returns
typed errors where the native caller can panic. Retry internals, native
scheduling, concurrent policy mutation, clock validation and later peer
work remain open. No captured execution, masks, compiled comparisons,
registration or gate. Next bind the setter at 2aebe8a to the time-lock
inputs before proceeding to state admission.
