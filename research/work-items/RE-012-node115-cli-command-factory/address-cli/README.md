# RE-012 #3927 address admission in delegate and change-validator-profile

Node-runtime, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 744edf7cac2b4f0e0283cd8932d5231f76592651. MIT Rust changes in
src/hl-node/src/cli.rs and tests/address_options.rs. Existing locked
node115-base dependency supplies address_text::parse_address20.

## Reproduce

From root, Python 3.12.3, rustc/cargo 1.95.0, debug defaults. Only
reconstructed Rust runs natively. Probe stops at parse_args.

    p=research/work-items/RE-012-node115-cli-command-factory/address-cli
    for d in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$d"
        python3 "$p/replay.py" "$d" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test address_options --test cli_and_workspace

## Evidence

Change types: non-ui

Proof of change: the same probe linked to the previous scalar build returned
1111 for bad and for forty zeros. Now bad yields 0000. Each pair covers
attached and separate arguments, validator first. Successful parses retain
the original input. Parent records.json identifies the two command bindings.
Replay checks all six method relocations, then the two RIP-relative calls
through 0x64e0b88. See offline.log for ELF VA FDE ranges, raw instructions
and tag branches. The static wrapper interpreter uses scripted parser tags
and formatter output. Changing the tag comparison from one to zero in either
wrapper admits the error case.

The reader contract comes from RE-001-node115-cid-address-reader. The replay
rechecks its static.json including FDE 0x150d640..0x150d941, prefix, padding
and iterator edges. The independent regex projects successful inputs only.
After optional lowercase 0x and zero padding, 20 yields require 40 hex
digits. A skipped character cannot fit. The Rust path discards decoded
bytes like the two wrappers. The target checks UTF-8 boundaries at the
suffix split. This projection rejects split characters and makes no claim
about panic versus error there.

Test results: seven focused tests passed and make verify catalogue-check
passed. Both build directories matched 21704/21704 decisions each, including
each ASCII byte except the line delimiter at each digit position. The 48
scalar regression cases still matched.

Runtime logs: offline.log includes input and output hashes and raw samples.
The comparison uses the reader model and static wrapper branches, without
native target execution. Native address error formatting, multiple-error
ordering and compiled identity remain open. No masks, registration or gate.
Next trace the distinct error formatters behind the two rejection branches.
