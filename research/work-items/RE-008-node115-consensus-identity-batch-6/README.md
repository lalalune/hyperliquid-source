# RE-008 · #3926 · Owned signed block admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `1a07efa6a`. Scope is `0x2786870..0x2786a19`, the 425-byte
wrapper between the RPC entries in the closure size ordering.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e, LLVM 22.1.2).

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-6
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes two direct compiler runs
and 16 combinations of certificate and outcome in the owned admission test.
The test checks ordering, full round values, exact error propagation, survival
of the block on success and a single release on each failure. Cargo output
includes warning counts and test results. Repository checks run separately.

Proof of change: [Records](records.json) preserve source and object hashes,
compiler command, ordered bindings and raw comparison offsets.
[Rebuilt section](rebuilt.hex) contains the Rust object body before relocation.

Runtime logs: [Rust tests and static comparison](validation.txt). No node
execution. The comparison unit is never linked or run.

## Observations and implementation

The [admission evidence](../RE-008-signed-message-admission-115/README.md)
and [batch caller](../RE-008-block-batch-filter-115/README.md) identify
the stake lookup, signer, rule and destruction paths. Both direct incoming
calls at 0x2706020 and 0x2e0eee4 are checked from their owning FDEs.

[The owned API](../../../src/node115-consensus/src/admission/owned.rs)
borrows the same block for each check. It propagates the provider's error
payload before calling either later operation, maps a false signer check
to the backend's signer error and returns the original block on success.
The native selector computes the composite certificate choice first and
then selects the primary-absent fallback. The round offsets are 0x58, 0xe8
and 0x60. Computing the outer guard first produced three register-selection
differences at 0x43, 0x44 and 0x47. Computing the composite choice first
reproduces all the instructions with unmodified rustc.

[Probe](probe.rs) models the observed field offsets, a 0x178-byte block,
a 0x48-byte error, the 0x2e success niche and signer tag 1. The endpoint
discriminants constrain the probe layout only. The intermediate error
variants, opaque certificate contents, actual release helper and allocator
implementation remain unclaimed. The release observer permits unwind.
The [allocator imports](../RE-008-node115-consensus-identity-batch-5/allocator.rs)
allow the vector deallocation call to remain external.

[Verification](verify.py) checks all 389/389 unmasked bytes and nine
four-byte RELA fields. There are 389 identical raw positions. All 425
bytes agree after applying S + A - P at the recorded placements. Changes
to predicates, tags, lengths and ownership instructions fail masked
comparison. Changes to each displacement fail full prediction. This adds
one relocation-qualified function. Helper closure and whole-ELF identity
remain open. No gate change.

## Overlap check after upstream recovery

The [recovered issue packet](../RE-008-i3926-signing-admit-timer-115/README.md)
was added to main in `da71e1739` while this work was in progress. It already
has a comparison for 0x2786870. Both object excerpts hash to
`0b4e4a87f9eedb84bf74178381f5d35b192df2ee7f2ca9612a424063fc104c75`
and all nine field offsets, types, widths and addends agree. The live
registry adopts its existing ID so staging either packet counts this FDE
once. This batch adds the owned crate implementation and an independent
reproduction of the same bytes. It is not a second discovery.
