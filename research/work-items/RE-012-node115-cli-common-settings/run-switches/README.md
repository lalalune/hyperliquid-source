# RE-012 #3927 run switch identity and occurrence counting

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b94cc5df187ffc83bd385524ad921f127b3f0b71. Independent MIT changes
in src/{hl-node,node-runtime}/src/cli.rs and node-runtime's common_run_settings test.

## Evidence

Change types: non-ui

Proof of change: the prior runtime test incorrectly grouped attached text with
a separate positional argument. Both reconstructed parsers now set the RPC
bit for --serve-eth-rpc=false and reject a subsequent --serve-evm-rpc.
All twelve switches share this suffix and single-occurrence policy.

Runtime logs: before.log and offline.log contain the static linked ELF VA
slices, FDE extents, resolved calls and actual hl-node parser output.
tests.log includes both parser suites. No captured code or services ran.

- Both factory sites 0x564e250/0x564e336 select 0x5656bf0. The twelve
  0x404 declarations reach 0x1638840 with bit 32 clear. The RPC record
  at 0x5658cf4 stores the same name at +0x78 and +0xc8 relative to
  rsp+0x700. The two alias paths write 13 bytes by reference at +0xb8
  through a 24-byte vector entry.
- Following the '=' split (see sibling command-factory/child-switches),
  0x1631d72 compares +0xc8/+0xd0. Failure tries the aliases at +0xb8
  with count at +0xc0. Both comparisons use bcmp slot 0x64df9f8.
  Equality branches at 0x1631d97 or falls through at 0x1631df3.
  After the special-option check, R12 becomes RDX at 0x1631e3f.
  The callee loads +0x78/+0x80 from that same record into R12/R13,
  passing these as RSI/RDX to 0x1667540. Thus the alias increments
  the canonical key. Equal-key increment at 0x166772c and the flag
  check at 0x1650848 lead to 0x1674f30 at count two. Toggling bit
  two (mask 2) suppresses rejection in the control. See sibling
  command-factory/child-occurrences for the shared validation walk.

Test results: 108/216 mismatches on base, zero on each build and 19
focused tests passed. A separated positional token must fail. The error
wrapper is a local regression expectation. This covers ordinary single-key
cases only. Runtime reports duplicates during scanning, so precedence with
other errors remains open. Local dry-run is excluded. No machine-code
equivalence, helper closure, masks, registration or gate requested.
Next check the two value declarations and their callback precedence.

## Reproduce

Root, Python 3.12.3, rustc and Cargo 1.95.0, locked debug builds.
Run the same probe on base with this packet present for before.log
(expected final assertion failure). Commands for the patched tree follow.

    p=research/work-items/RE-012-node115-cli-common-settings/run-switches
    readelf -rW artifacts/node/115/hl-node | grep 64df9f8
    for target in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$target"
        python3 -B "$p/replay.py" "$target" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test writer_switch_suffix --test cli_and_workspace --test child_switches --test pending_run_values --test command_help
    cargo test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test common_run_settings --target-dir src/hl-node/target
