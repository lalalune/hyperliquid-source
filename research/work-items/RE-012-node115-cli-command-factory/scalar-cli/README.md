# RE-012 #3927 scalar reasons at the CLI boundary

Node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d8ce0b4c751bc673bdaa4c30758d6b829a297967. Independent MIT Rust
in src/hl-node/src/cli.rs and tests/cli_and_workspace.rs.

## Reproduce

From root with Python 3.12.3 and rustc/cargo 1.95.0, debug defaults and
src/hl-node/Cargo.lock. Run only the reconstructed CLI on error paths.

    p=research/work-items/RE-012-node115-cli-command-factory/scalar-cli
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test cli_and_workspace
    python3 "$p/replay.py" src/hl-node/target/debug/hl-node | diff - "$p/offline.log"
    cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir /tmp/node2
    python3 "$p/replay.py" /tmp/node2/debug/hl-node | diff - "$p/offline.log"

## Evidence

Change types: non-ui

Proof of change: staking-deposit --wei=18446744073709551616 with
--chain=Testnet previously printed only 'invalid u64 value "18446744073709551616" for --wei'.
Errors now retain the callback reason through Display and main. Parent
records.json supplies the command associations and method slots. See sibling
scalar-diagnostics/offline.log for complete ELF VA callback bytes and literals.
The replay reads the FDE boundaries and interprets the target via the same
static harness. The current digit takes precedence over a simultaneous
multiply overflow at 0x56545a0. An earlier overflow wins over later junk.

Test results: six workspace CLI tests passed. Two builds matched 48/48
reason suffixes each including attached and separate forms across five
bindings. In-memory changes to the plus and true comparisons reverse valid
controls. make verify catalogue-check passed.

Runtime logs: offline.log contains raw reconstructed stderr lines and inputs.
Only callback text is compared to target. Option rendering, exit 2 and
argument splitting are local regression checks. No clap formatting,
multi-error precedence, helper ABI or compiled equivalence claim. No masks,
window registration or gate. Next connect the two address callbacks.
