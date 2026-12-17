# RE-012 #3927 — preserve the delegate validator rejection reason

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 353505fc6bf05dea6be42ff0c8ed7430da5ce36d. Independent MIT Rust in
src/hl-node/src/cli.rs and tests/address_options.rs.

## Reproduce

From root, Python 3.12.3, rustc/cargo 1.95.0, locked debug builds.
Only reconstructed parse_args runs. Target is read as ELF data.

    p=research/work-items/RE-012-node115-cli-command-factory/validator-reason
    for t in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$t"
        python3 "$p/check.py" "$t" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test cli_and_workspace --test address_options
    make verify catalogue-check

## Evidence

Change types: non-ui

Runtime logs: before.log and offline.log include fixture and output SHA-256,
raw VA slices and FDE bounds. Run the same probe on the prior build to
reproduce before.log (expected failure). Compare the reason inside the
local error envelope, plus successful spelling retention. Both option
forms. See sibling address-cli for bindings and reader acceptance proof.
No native execution, byte equivalence, masks, registration or gate.

Proof of change: 0x5654953 drops the error then stores 179 as a u16.
The indirect call through 0x64e28a0 resolves to 0x46ef710. Signed table
entry 179 relative to 0x7d8c1c reaches 0x46f259a. That arm tail-dispatches
through writer slot +24 with 16 bytes at 0x455250. Inferred Display
reason is Parse CValidator. Adjacent tag and shortened length disagree.
Writer internals, outer clap text and other enum arms remain open.

Test results: 408 mismatches before, zero of 414 after in each build.
Eight tests and repository checks above passed. Next trace signer errors.
