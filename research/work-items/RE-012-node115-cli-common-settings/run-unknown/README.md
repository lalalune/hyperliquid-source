# RE-012 #3927 run option misses before value callbacks

Node-runtime on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fe855d3fc464a7f01f8e7902d46a582a6758eda7. Independent MIT Rust in
src/node-runtime/src/cli.rs and tests/target_behavior_115.rs.

## Evidence

Change types: non-ui

Proof of change: the runtime generic fallback admitted --serve-evm-rpcx
and swallowed misspelled writer options. A preceding invalid style used
to hide the unknown argument. The runtime now reports the lookup miss
before validation and preserves the first bad style on scan success.

Runtime logs: before.log and offline.log contain linked VA bytes, FDE
extents and both parser results. previous-test.log preserves the failed
assertion from 11e7ff41c. tests.log records the corrected positive RPC
output check, retained separate-token rejection and new negatives.

- Both call pairs at 0x564e23a/250 and 0x564e320/336 resolve to app
  initialization and the common constructor. The parent packet binds
  fourteen long names. Sibling run-switches identifies the RPC alias.
  Following the '=' split, exhaustion of 0x1e8 records at 0x1631bcc
  enters the flag scan. Equality on primary or alias goes to 0x1631df5
  and then the flag call at 0x1631e47. The suffix does not participate
  in name equality. Both modes set the RPC bit even for '=false'.
- Flag exhaustion at 0x1631d6c reaches two setting checks. Signed
  displacements from 0x46d124 select 0x166ac29 and 0x166acc0.
  Bits 18 and 35 are clear in the app initialization at 0x163a560.
  Toggling either changes the path. The inference assumes these two
  defaults remain clear when parsing. Propagation through all app
  helpers remains open.
- The ordinary UTF-8 path at 0x1631f8d selects 0x1635940. Its direct
  call to 0x1673b90 uses the formatted parts at 0x447d27 and writes
  kind 1 at +48. The wrapper copies 56 bytes. Non-sentinel results
  leave via 0x163207a and 0x16344a0 before validation at 0x16343d1.
  Thus lookup beats a bad style or repeated switch. See root-chain
  under RE-012-node115-cli-command-factory for child propagation.
  The Rust wrapper, quoting and option display are local choices.

## Reproduce

Root, Python 3.12.3 and Cargo/rustc 1.95.0 debug. Use the root-chain
README staging and test commands at commit 1a8be0f41, including its
two isolated lock resolutions and source copies. The only additional
base file in the two crates was target_behavior_115.rs. Copy it from
the base below before the negative runs. No repository lock changes.

    r=research/work-items/RE-012-node115-cli-common-settings/run-unknown
    d=work/chain3927
    f=src/node-runtime/tests/target_behavior_115.rs
    git show fe855d3fc464a7f01f8e7902d46a582a6758eda7:$f >"$d/$f"
    cargo test --locked --offline --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test target_behavior_115 cli_enforces # expected failure
    python3 -B "$r/check.py" src/hl-node/target >"$d/negative.log" # expected assertion
    diff "$d/negative.log" "$r/before.log"
    cp --parents src/node-runtime/src/cli.rs "$f" "$d"
    for t in src/hl-node/target /tmp/node2; do
        cargo build --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir "$t"
        python3 -B "$r/check.py" "$t" | diff - "$r/offline.log"
    done
    cargo test --locked --offline --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test target_behavior_115 cli_enforces
    cargo test --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target --test root_chain --test writer_switch_suffix --test cli_and_workspace --test child_switches --test pending_run_values --test command_help
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test common_run_settings
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test runtime_integration cli_parsing_and_node115_validators

## Results and limitations

Test results: runtime mismatches 360/384 before, zero on two builds.
hl-node remained at zero. The 360 negatives vary two spelling mutations,
two suffixes, three prefixes, both commands and fifteen spellings. The
24 controls read RPC output rather than inferring it from parser success.
All 24 focused tests passed. Running the earlier run-switches, run-values
and root-chain Python replays against src/hl-node/target reproduced each
offline.log exactly. Session make verify passed and catalogue-check found
stale shared README.md. No captured execution, masking, byte registration,
helper closure or gate. Excludes suggestions, usage rendering, help/version
actions, standalone -- and other command tables. Next trace pending child
options when another long name follows.

Additional concurrent-main check with the expanded hl-node graph:

    d=work/live3927
    mkdir -p "$d"
    git archive "f038f14a65de777b52022e4ef7f51775f195f4e3" src|tar xf - -C "$d"
    cp --parents src/node-runtime/{src/cli.rs,tests/target_behavior_115.rs} "$d"
    for x in hl-node node-runtime; do cargo metadata --offline --format-version 1 --manifest-path "$d/src/$x/Cargo.toml" >/dev/null; done
    cargo build --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target
    python3 -B research/work-items/RE-012-node115-cli-common-settings/run-unknown/check.py src/hl-node/target >/tmp/live3927log
    diff -q research/work-items/RE-012-node115-cli-common-settings/run-unknown/offline.log /tmp/live3927log
    cargo test --locked --offline --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test target_behavior_115 cli_enforces
