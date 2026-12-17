# RE-012 #3927 — mode-2 alerter admission after bind

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dc64185cec10f7e44607d7862616c7d84419f3be. Independent Rust in
src/hl-node/src/cli.rs with tests/nonvalidator_startup.rs.

## Evidence

Proof of change: the prior caller skipped the alerter entirely. The added
bind_with_time_locks accepts a decoded setting provider and visits the
two directories before root selection. bind_and_resolve delegates with
absent input. See before.log for the original missing method.

Parent verify.py establishes the mode copy at S+140. first-listener/trace.py
tracks chain to S+151 and +ad1. After readiness the poller loads the mode
pointer and chain, then calls via 64e7420 at ELF VA 2aebe8a. trace.log
pins the FDEs, file offsets, bytes and flag template. 50dad90 returns
payload 2 on the early missing path. At 5a69ee6 tag 1 drops an error.
On chain 3 both error and payload 2 reach 5a69f02 where mode 2 skips
the loop. Other chains require payload 1. Assume canonical optional bool
encoding (0 false, 1 true, 2 absent) and normal returning helpers.
The flag loader and provider internals remain opaque.

5a69f30 starts kind 0, 5a69f40 advances to 1 then exits via 5a6a4eb
on the second backedge. 5a69c10 selects the literal names by SIL.
The fixture crosses all three admitted chains and four decoded outcomes
with pending then ready, including later missing Mainnet roots. Inverting
five branches changes the matrix (the error-tag inversion uses a
synthetic non-0/1/2 payload for an undefined error byte).

## Reproduce

From repo root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0.
On the base, locked Cargo failed before compilation. An ignored copy
regenerated its lock offline, adding only node115-owned-frame-send under
node115-peer-queue (lock SHA-256
290176f6f7d4556e8de83bc936d0f4781178faadca5aad4b3b56466edb169a9b).
Use a fresh directory. To replay the negative test substitute the base
cli.rs in the copy before running Cargo.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    python3 -B "$p/verify.py"
    python3 -B "$p/first-listener/trace.py" | diff - "$p/first-listener/trace.log"
    python3 -B "$p/alerter-gate/trace.py" | diff - "$p/alerter-gate/trace.log"
    x=$(mktemp -d -p work)
    mkdir -p "$x/src/hl-node"
    cp -r src/hl-node/{Cargo.*,src,tests} "$x/src/hl-node/"
    for f in src/*; do [ "$f" = src/hl-node ] || ln -s "$PWD/$f" "$x/src/"; done
    ln -s "$PWD/src/hl-node/vendor" "$x/src/hl-node/"
    cargo generate-lockfile --offline --manifest-path "$x/src/hl-node/Cargo.toml"
    for target in src/hl-node/target /tmp/node2; do
      cargo test --offline --locked --manifest-path "$x/src/hl-node/Cargo.toml" --target-dir "$target" --test nonvalidator_startup --test gossip_override --test cli_and_workspace --test pending_child --test root_chain
    done

## Results and limitations

Runtime logs: trace.log and filtered tests.log, before.log. Test results:
16 tests per build, parent 10/10 controls. make verify passed on base,
catalogue-check reported shared README.md drift. No network, captured
execution, thread creation, native code match, normalization, registration
or gate. Next recover the two words delivered per visitor at 5a6a45d.
