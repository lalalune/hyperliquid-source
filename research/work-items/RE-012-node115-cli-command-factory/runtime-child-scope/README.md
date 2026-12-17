# RE-012 #3927 runtime child scope through command construction

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5521efd03e702eae310b225175c00277ffb54ddb. MIT Rust in
src/node-runtime/src/cli.rs and tests/child_scope.rs.

## Evidence

Change types: non-ui

Proof of change: the generic runtime scanner accepted foreign switches,
consumed separate words as flag values and overwrote repeated paths.
The signed action decoder even assigned delegate and Slack arguments
to the action command. The selected commands now check their own
names and reuse the occurrence and pending-value handling. The existing
public action and approval fields remain available with neutral values
when constructed from CLI input. The tests exercise parse_action with
a synthetic integer. No command side effects run.

At linked ELF VAs, factory.log scans the full 0x564e1a0..0x56544a9
FDE for RIP-relative indirect calls resolving to the known registration
and common constructor functions. It recovers 24 and two respectively.
Omitting each registration breaks the comparison. In construction order
the action group 0x564eab8..0x564ee99 has one local call at 0x564ee31.
Approval from 0x5653738 has none. Only the run groups call 0x5656bf0.
Parent records.json supplies the command allocation boundaries and
literal bindings. Attribution by construction order remains inferred.

Both logs record the selected groups, raw bytes, FDEs and call edges.
The scanner re-enters at 0x1633e56 with the selected table. Option
exhaustion at 0x1631bcc reaches the flag lookup. The two 0x404 words
at 0x56518c6 and 0x5651b78 select presence for snapshot switches,
including attached false. The eight 0x425 words select required values.
At 0x1650848 and 0x1651a06 count two with bit 2 clear leads to
0x1674f30. See ../child-occurrences for the count walk and
../pending-child for the classifier. Misses assume ordinary settings
as checked in ../../RE-012-node115-cli-common-settings/run-unknown.
No error wording or cross-key validation order equivalence inferred.

## Reproduce

From repository root with Python 3.12.3, GNU objdump 2.42 and
rustc/Cargo 1.95.0, Linux x86-64 debug. Isolated offline lock resolution.

    d=work/pending3927
    q=research/work-items/RE-012-node115-cli-command-factory/runtime-child-scope
    mkdir -p "$d"
    git archive 5521efd03e702eae310b225175c00277ffb54ddb src | tar xf - -C "$d"
    for x in hl-node node-runtime; do cargo metadata --offline --format-version 1 --manifest-path "$d/src/$x/Cargo.toml" >/dev/null; done
    python3 -B "$q/factory.py" | diff - "$q/factory.log"
    cargo build --locked --offline --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target
    python3 -B "$q/check.py" src/hl-node/target >"$d/negative" # expected assertion
    diff "$d/negative" "$q/before.log"
    cp --parents src/node-runtime/{src/cli.rs,tests/child_scope.rs} "$d"
    for t in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir "$t"
        python3 -B "$q/check.py" "$t" | diff - "$q/offline.log"
    done
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test child_scope --test common_run_settings --test cli_results
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --lib cli::tests
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test target_behavior_115 cli_enforces
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test runtime_integration cli_parsing_and_node115_validators
    for x in "$q/../pending-child" "$q/../../RE-012-node115-cli-common-settings/run-unknown" "$q/../child-occurrences"; do python3 -B "$x/check.py" src/hl-node/target | diff - "$x/offline.log"; done

## Results and limitations

Runtime logs: before.log and offline.log show input and both responses
in front-end then runtime order. tests.log records filtered results and
source and staged lock digests.

Test results: 275 cases per decoder, 254 runtime mismatches and zero
front-end mismatches before, zero on both builds after. All 13 focused
tests passed. Three prior replays reproduced their logs. Session make
verify passed. catalogue-check found stale shared README.md. No captured
execution, byte registration, masks, full helper closure or gate.
Only the six listed non-run commands and pending run lookup misses
were compared. Other indirect registrations, generated options, and
multiple simultaneous errors remain open. Next recover profile handoff
for the required state path, name and unjailed flag.
