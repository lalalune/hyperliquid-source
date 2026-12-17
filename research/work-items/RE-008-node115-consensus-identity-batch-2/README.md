# RE-008 · #3926 · Which producer does the TC verifier enter?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5831b5b13cfbac731350a4a1ab12b51b53e9968b`. Consensus component.
All addresses are ELF VAs. No live node, signing, keys or chain activity.

## Reproduce

From repository root, Python 3.12.3 with Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2), GNU objdump 2.42.

```bash
D=research/work-items/RE-008-node115-consensus-identity-batch-2
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py"
objdump -d -Mintel --start-address=0x564b510 --stop-address=0x564b5e4 artifacts/node/115/hl-node
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Evidence

Change types: non-ui

Test results: [Offline tests](validation.txt) include the 18 combinations
of selector and count, two independent compiler runs and crate tests.

Proof of change: The [closure packet](../RE-008-node115-consensus-closure/records.json)
identifies a 212-byte business FDE without a registered comparison on base.
[tc_dispatch.rs](../../../src/node115-consensus/src/tc_dispatch.rs)
now reproduces this entry with [two observing callbacks](probe.rs).
[Records](records.json) include actual object relocations, caller and
callee hashes, command line and full difference offsets.

Runtime logs: [Verification output](validation.txt) and [raw object section](rebuilt.hex).
The verifier authenticates the ELF and decodes the caller and entry from
their unwind starts. The [prior cancellation analysis](../RE-008-tc-parallel-abort-115/PROOF.md)
covers the surrounding flow.

## Observations and implementation

At 0x596073a..0x596078a the caller takes a context pair, calls 0x4da8e80,
and stages three words followed by the 32-byte producer. Its direct call
at 0x5960785 enters 0x564b510. At entry the byte at stack +14 is cleared.
The consumer holds two equal addresses, the flag address and the incoming
task pointer. The code snapshots task +24..+56 and tests the first qword
against zero. Nonzero passes the whole snapshot and an extended consumer
to 0x5aac2c0. This arm also copies the producer beside the address used
for the extra operation. Zero passes just the trailing three words and
the original consumer to 0x5b3dde0. Both return the caller's result pointer.

The safe Rust view keeps address words opaque. Unit references model
zero-sized operations, and AtomicBool models shared cancellation. Source
types and atomic ordering are inferences. The probe makes both argument
bundles opaque at the backend boundary and returns 72 bytes of observations.
The probe's contents are test diagnostics. No backend code or result
semantics are credited. The existing public TC verifier remains sequential.

## Results and limitations

Of one selected FDE, zero raw-equal, one relocation-qualified, zero
unmatched. 206/212 bytes agree raw and 204/204 outside the two PLT32
operands at offsets 166 and 196. Applying S + A - P at the observed
destinations predicts the full target. A changed flag initializer or
inverted branch fails masked comparison. Each altered displacement
passes the mask and fails the destination check.

The [closure record](../RE-008-node115-consensus-closure/records.json)
has 68 distinct FDEs across its overlapping sets. The registered heartbeat
and quorum bodies already covered 550 bytes. This entry brings the
intersection to three FDEs and 762 bytes. Those sets give no full component
denominator. Scheduling, cleanup, helper identity and integrated ELF
equivalence remain open. No gate change. Next by size is the 375-byte
liner selector at 0x4ec7ff0.
