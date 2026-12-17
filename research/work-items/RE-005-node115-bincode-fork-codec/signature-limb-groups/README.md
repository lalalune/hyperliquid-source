# RE-005 | Signature budget boundaries before the header

Serialization fork, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 601ba7366f6849dd7d4e3bdb7ae7bdd794da6434.

## Evidence

Change types: non-ui
Proof of change: The base fork could decode the same successful tuple
([u64; 8], u8) but retained 64 instead of 32 on initial reservation
failure and a malformed first limb. Both negative tests failed in before.log.
The independent BlockSignature in src/bincode-fork/src/de.rs now splits
the charge at the fourth limb and accepts an arbitrary final octet.
Runtime logs: after.log, static.log (offline Rust and static ELF only).
Test results: 30/30 debug and release. signature_groups.rs checks
175 cases (65 budget cuts, 3 overflows, 9 byte cuts, 2 successes,
32 invalid markers and 64 truncated wide limbs). The separate reader's
read_four verifies limb cursor, charge and successful values. Explicit
expectations cover the raw byte and exact error diagnostics.

Static ELF VA excerpts follow 0x4fbadad to 0x4fb7760. Failure from
0x5821020 at 0x4fb778c skips the header call at 0x4fb77ff.
Full signature and group FDEs show the calls at 0x5821033 and
0x5821066, overflow before charge store at 0x582156f, then limit
comparison, refund and four 0x5821250 reads. Recovery checks overflow
at 0x58210bb, stores before limit rejection and only then checks input.
See sibling vector-prefix-diagnostics for the indirect slow marker path.
Names and grouping are wire projections. No native execution, compiled
comparison, masks, ABI, verification of signatures, header equivalence,
window registration or gate claimed. Next bind vote row reservations.

## Reproduce

From repository root with tools and lock hash in static.log, run

    bash research/work-items/RE-005-node115-bincode-fork-codec/signature-limb-groups/static.sh
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --release

For before.log use the new test on base with the actual expression
replaced by <([u64; 8], u8)>::decode(&mut d) and add --test signature_groups.
Cargo paths redacted. make verify passed. catalogue-check flagged existing
README inventory drift (277 versus 289 top-level manifests and 6732
versus 6733 work items before staging). Neither count changes here.
