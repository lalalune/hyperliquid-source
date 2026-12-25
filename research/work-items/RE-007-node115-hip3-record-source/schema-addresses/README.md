# RE-010 #3920 dex-registry HIP-3 schema address fields

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dac1f458075ca8aae2ac083dd870412e2e45ad48. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: The previous metadata projection stopped at the schema
pointer. src/node115-hip3-disabled-record/schema.rs now takes the separately
supplied pointee and emits three consecutive MessagePack fields. It never
dereferences a native pointer. The caller supplies the enclosing collection,
name and full_name before this fragment and the two later fields after it.

ELF VAs 0x2bc212c and 0x2bc213b load +0x128 and call the writer at
[0x2bc1520,0x2bc17b8). Its deployer starts at +0x70. The comparisons
at 0x2bc169c and 0x2bc1711 select +0x85 and +0x9a only when the preceding
byte equals one. Otherwise 0x226a420 writes c0. The corresponding keys
are oracle_updater and fee_recipient. Noncanonical bytes test machine
branch behavior only. No Rust enum validity is inferred.

The calls at 0x2bc1660 and 0x226a69a share GOT slot 0x64e4d08. The
R_X86_64_RELATIVE record at file offset 0x144d68 resolves to 0x2eabb50.
The 42-byte destination, 20-byte input, zero trim flag, 3078 prefix bytes
and lowercase table at 0x455d40 establish fixed-width address text.
[Offline output](offline.log) includes the five complete decoded FDEs,
raw RELA bytes and table. String framing uses the existing crate codec.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/schema-addresses/replay.sh`.
Then run the sibling limits-wire/replay.sh with bash, the parent verify.py
with python3 -B and sha256sum -c on the parent MANIFEST.sha256.
Rust 1.95.0, Python 3.12.3 and Capstone 5.0.7. Two locked offline release
builds agree. Nine tests, Clippy, formatting and 168 prior limits outputs
passed. The 2,048 schema comparisons cover both modes and every byte in
each option tag while varying payloads. Nonzero presence, swapped offsets
and trimmed leading zeros differ in 1,524, 1,026 and 192 cases.

Runtime logs: [Replay](offline.log) compares the existing batch-4 compiled
schema body from RE-007-node115-dex-registry-identity-batch-4. Raw equality
is 578/664. Applying 22 recorded PC-relative displacements to checked
destinations gives 664/664. No further masks. This adds call and data
evidence for an existing window. No registration or gate requested.

The fragment is independently authored. Compiled equivalence for this API,
allocation errors, remaining helpers, vtables and whole-ELF identity remain
open. Next resolve the +0x30 and +0x50 fields at 0x2bc175a and 0x2bc1772.
