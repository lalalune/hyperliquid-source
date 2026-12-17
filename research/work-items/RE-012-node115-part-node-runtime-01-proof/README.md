# RE-012 #3927 Short help and version clusters in hl-node

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. All addresses are linked ELF VAs.

Does the CLI consume a second character after short help or version?
The independent parser in src/hl-node/src/cli.rs previously matched the entire
short token. Its shared display_action now selects the first short character
for root, child and pending captured values. Long names still split at '='.
src/hl-node/src/main.rs prints the selected help or version and returns success
before command execution. This path uses the existing node_runtime::cli labels
and local help functions. No new dependencies or changes to chain, address,
output or node115-cli-validators callbacks.

## Observations

[target.log](target.log) records raw bytes and Capstone Intel disassembly,
seven actual .eh_frame extents and three ELF RELATIVE writers. No masks.
The parser calls through 0x64e1c40 at 0x163180c into 0x16300c0. The latter
skips hyphens at 0x16300f0. The default settings word at 0x163a560 and
signed table at 0x46d124 give clear bits 18 and 35 for selectors 2 and 38.
Thus 0x163013f and 0x16302f4 bypass the preliminary scan and reach 0x1630303.
For nonempty ASCII-leading input 0x1630340 loads one byte, advances the cursor,
and the normal path increments App+0x240. After option lookup the flag match
sets bit 0x20 at App+0x1ec. The h and V stores at 0x1637c35 and 0x1637ea5
use the fields compared at 0x163048a and 0x16304bb. Selectors 34 and 33
test bits 8 and 9, both set by default.

The calls at 0x16304b3 and 0x16304e4 reach 0x1638380 and 0x1639750.
Their display results carry kinds 15 and 16 at offset 0x30. A returned
string capacity or zero differs from the high-bit sentinel at 0x16304e9.
The jne at 0x16304f8 then takes the result copy at 0x1630b80 and cleanup
at 0x1630b1b, skipping the cursor/end comparison and back edge at
0x16305a4/0x16305ae. The caller repeats the sentinel check at 0x1631843
and copies the kind at 0x16331c6. See also the prior
[version labels](../RE-012-node115-cli-version-labels/README.md) and
[exit kinds](../RE-012-node115-cli-empty-help/README.md) packets.

## Interpretation and limits

For the standard enabled h/V entries the first display flag wins even with
a conflicting or unknown suffix. The Rust tests include 13 positive cases
and five rejection controls. Pending-value routing relies on the existing
classifier reconstruction. No claim for custom settings, arbitrary short
options, formatter failures, non-UTF-8 argv or exact rendered output.
The 117 branch destinations establish instruction alignment within the
scanner, not complete reachability. Its 3024 bytes are already catalogued
under foundation clap 2.34.0. No new compiler identity, registration or gate.
A separate follow-up could check unknown short flags after pending values.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Run
`bash research/work-items/RE-012-node115-part-node-runtime-01-proof/check.sh`
from the repository root for manifest, static replay and ten real Cargo
integration suites. Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, rustc 1.95.0 (59807616e), GNU objdump 2.42 for initial inspection
(`objdump -d -Mintel --start-address=0x16300c0 --stop-address=0x1630c90 artifacts/node/115/hl-node`).
Cargo warned about an unused zerocopy patch. No target execution.

Proof of change: with only tests/short_display.rs added to the base crate,
`cargo +1.95.0 test --offline --locked -j2 --manifest-path src/hl-node/Cargo.toml --test short_display`
failed on -hV with UnknownOption. Both new tests and 37 related tests pass
after the fix. The verifier inverts the actual jne opcode in memory after
digest verification and rejects it independently of the digest check.

Runtime logs: [base failure](before.log), [focused test lines](after.log)
and [static replay including negative control](target.log).
