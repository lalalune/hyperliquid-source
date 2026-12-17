# RE-012 #3927 — attached text on command-specific switches

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 615b5b823416233f9b46834c7a07cd0dacf9b1c1. Independent MIT Rust
in src/hl-node/src/cli.rs and tests/child_switches.rs.

## Reproduce

From root with Python 3.12.3 and Rust/Cargo 1.95.0. Locked debug defaults.
Only the reconstructed parser runs. No file access by parsed commands.

    p=research/work-items/RE-012-node115-cli-command-factory/child-switches
    for t in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$t"
        python3 -B "$p/check.py" "$t" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test child_switches --test cli_and_workspace --test writer_switch_suffix --test address_options

## Evidence

Change types: non-ui

Proof of change: --include-users=false used to fail. All four non-run
switches now set presence even for empty or false suffixes. Parent
records.json identifies the commands. At ELF VAs 0x564f7f9, 0x56518ed,
0x5651ba2 and 0x5652c89 the replay resolves the registration call and
reads both lengths, RIP-relative name and 0x404 word. Setting bit 0x20
in each word reverses the registration test at 0x1638d2d.

The first equals comparison at 0x1631b16 leaves the prefix in r14/r15.
The 0xf0 stride lookup compares +0xc8/+0xd0 at 0x1631d72. All four
names bypass the help/version special cases. The call at 0x1631e47
passes the flag record to 0x162cee0 without binding the suffix.
See RE-012-startup-output-settings-115/writer-switch-suffix for the
shared parser disassembly. Inferred presence only. Separate words and
misspelled switches are negative regression controls.

Runtime logs: before.log (same probe on base, expected assertion failure)
and offline.log include FDE extents, raw linked VA bytes and all outcomes.

Test results: 24/36 failures before, 0/36 on both builds. tests.log has
12 passing tests. make verify failed on src/node115-risk-candidate-scan/lib.rs
digest, make catalogue-check on stale README.md. Neither changed here.
No byte comparison, masking, native execution, gate or window request.
Alias selection, repeated switches and multi-error priority remain open.
Next trace occurrence limits in the matched-argument walk.
