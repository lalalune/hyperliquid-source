# RE-012 #3927 From tag 2 to the first gossip listener

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6f6fb0cf60353e830d28d0a22280963251a9d633. Independent Rust changes
in src/hl-node/src/{cli,main}.rs and tests/nonvalidator_startup.rs.

## Evidence

Change types: non-ui

Proof of change: ordinary launch stopped after parsing for every chain.
The executable now handles the Local rejection, runs the Sandbox empty
policy path and requests a verified artifact on the other two chains.
The caller keeps the policy while preparing the listener. No provider is
configured in this offline executable. Missing input returns an explicit
error. No listener starts. Exit statuses 4 (configuration) and 3 (disabled)
are local adapter choices. Native Local panics. The two offline workspace
options and validator behavior are unchanged.

Linked ELF VAs and actual FDE bounds, offsets, SHA and bytes in trace.log.
The parent packet binds tag 2 to 2ae45b7. The load from +1e8 reaches
+290, poller +70. Zero branches to the 17-byte unsupported chain panic.
Reusing the parent byte tracker from +70 through +72 and the selected
setter path gives +c9, +111, +151 then EDI at 2aebdc7. Five omitted
moves independently lose that tag. Slot 64e7418 resolves to 4ec71b0.
The unsigned test above 1 separates verified policies from empty ones
(see RE-012-node115-gossip-artifact-snapshot). RAX is saved at +168.
The word zero at +c7c is listener +194/+195 relative to +ae8. State
zero selects 2a64168 and port index zero selects 4001 at 607018 with
IPv4 wildcard. The chain names use the existing runtime mapping.

## Reproduce

Bash from repo root with this patch checked out. Tool versions and
source digests in tests.log. The base lock rejected --locked. Isolated
offline resolution matched upstream 8385ddd79's lock SHA exactly.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/first-listener
    python3 -B "$p/../verify.py"
    python3 -B "$p/trace.py" | diff - "$p/trace.log"
    d=work/nv3927
    mkdir -p "$d"
    git archive 6f6fb0cf60353e830d28d0a22280963251a9d633 src | tar xf - -C "$d"
    for x in hl-node node-runtime; do cargo metadata --offline --format-version 1 --manifest-path "$d/src/$x/Cargo.toml" >/dev/null; done
    cargo build --locked --offline --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target
    cp src/hl-node/target/debug/hl-node "$d/before"
    python3 "$p/check.py" "$d/before" # expected assertion, before.log
    cp --parents src/hl-node/{src/{cli,main}.rs,tests/nonvalidator_startup.rs} "$d"
    for t in src/hl-node/target /tmp/node2; do
     cargo test --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir "$t" --test nonvalidator_startup --test gossip_override --test cli_and_workspace --test pending_child --test root_chain
    done
    for t in src/hl-node/target /tmp/node2; do python3 "$p/check.py" "$t/debug/hl-node" | diff - "$p/after.log"; done

## Results and limitations

Runtime logs: before.log, after.log, trace.log and filtered tests.log.
Test results: four offline adapter mismatches before, zero after twice.
13 tests passed per build including policy retention and denial. Parent
route verifier passed 10 corruption controls. make doctor and make verify
passed. make catalogue-check reported shared README.md drift.

Selected normal path assumes the entry chain convention, helper
preservation and intervening setup success. Logging, native updater,
authentication internals, binds, async retries and actual network effects
are outside this claim. No target execution, code comparison, masks,
registration or gate. Next trace listener readiness into root selection.
