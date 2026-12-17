# RE-001 #3906 — mode-2 auxiliary output before root selection

Node runtime, Linux x86-64 #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4b1299902ba8dfe68f89c7f159f158126de70016. The paired tests used
6143ad0801d9b8302fe0c18790eb0a8616a9711e. The final refresh left hl-node
unchanged and all 21 tests passed again. Independent MIT Rust in
src/hl-node/src/cli.rs and tests/nonvalidator_output.rs.

## Evidence

Change types: non-ui

Proof of change: the existing post-parse listener continuation went from
the time-lock check directly to GossipStartup::resolve. The new consuming
ParsedCommand::start_non_validator_with_output passes the owned settings
to AuxOutput::open between those steps and returns the writers and optional
RPC store alongside the startup result. Existing projections still allow
inspection without file effects. Ordinary offline main stops before bind.

Linked ELF VAs in trace.log. The parent packet binds CLI tag 2 to poller
FDE 0x2aeaef0..0x2af0654. At 0x2aeb5dc mode 2 jumps to 0x2aebb0a.
The ready listener falls through at 0x2aebe0a. After the time-lock call
at 0x2aebe8a, the guard at 0x2aebfc9 tests the admitted chain byte from
state +0x72 via +0xb21. On the nonzero path 0x2aec025 calls through
RELATIVE slot 0x64e7428 to 0x51cf360 with RSI = rsp+0x3e0 and RDI =
state+0xb30. The byte trace carries the leading 24 reader bytes unchanged,
then zero for sampling, then reader +0x18..+0x23 into setter +0x19..+0x24.
Thus serve-evm-rpc reaches +0x23 and serve-info reaches the adjacent byte.
See [setter evidence](../../RE-012-node115-aux-output/README.md) for
writer gates, lazy streams and DB column order. The result tag comparison
at 0x2aec032 splits the paths through 0x232e7d0 or the high-bit sentinel.
Both converge at 0x2aec0e2 before 0x2aec151 calls 0x2af0660. The parent
and listener-to-roots traces cover the mode-2 child and root selector.

## Reproduce

Bash from repository root. Versions and hashes in after.log. For before.log
apply only the new test to the base and run the first Cargo command.
Run both on the patch. The static commands in replay.log use the same
working directory, redirect listener-to-roots stdout to $w/roots.log.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    w=work/w7/aux
    mkdir -p "$w"
    cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$w/target" --test nonvalidator_output
    cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$w/target" --test nonvalidator_output --test nonvalidator_startup --test cli_and_workspace
    python3 -B "$p/aux-output/trace.py" | diff - "$p/aux-output/trace.log"
    for part in first-listener alerter-gate; do
      python3 -B "$p/$part/trace.py" > "$w/$part.log"
      diff -u "$p/$part/trace.log" "$w/$part.log"
    done

Test results: E0599 on base, two focused passes and 21 passes including
related tests on the patch. Policy failure stops before file effects.
Pending bind defers both visits and writers. Missing Mainnet roots fail
after output setup. Sandbox fixtures separate RPC from info, verify
columns [23,21,22], fills and TWAP batch directories, selector bytes
and inactive sampling. Six instruction changes rejected. Parent and
setter checks passed. Both additional diffs report only Capstone 4.0.2
versus 5.0.7 in the version header.

Runtime logs: before.log, after.log, trace.log, replay.log. Cargo excerpts
omit dependency warnings and compilation noise. initial.log preserves
the intermediate failed file assertion on 5961455595625ddc285cd39e835d9dd02e737fe6.
RecordWriter prepares directories and defers opening until use or drop.
The final fixture checks directories during setup and files after drop.

## Limits

Static selected windows assume unchanged reader fields across the entry
gap, successful intervening calls, normal reference counts and no aliased
writes to tracked bytes. Bind, policy, setting, clock, environment and
store operations are injected. Tests use temporary local files. No captured
execution, networking, compiled identity comparison, masks or gate credit.
Native unwind effects and the post-setter store handling remain unresolved.
Next trace the result passed to 0x232e7d0 across the startup poll.
