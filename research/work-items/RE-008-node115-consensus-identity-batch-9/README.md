# RE-008 · #3926 · Validator history predecessors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c46974238`. Can the two validator history providers share a Rust
implementation and still reproduce both complete machine-code bodies?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) records four fresh builds,
instruction and placement controls, and the locked consensus crate tests.
The repository checks run separately.

Proof of change: [Lookup](../../../src/node115-consensus/src/proposer/history.rs),
[tests](../../../src/node115-consensus/tests/validator_history.rs),
[comparison and bindings](records.json) and [unlinked Rust text](rebuilt.hex).

Runtime logs: [Static comparison and Rust tests](validation.txt).
The probes emit relocatable objects only. No captured process was executed.

## Observations

| Provider | FDE (exclusive end) | RELATIVE slot | Raw equal | Outside RELA | Placed |
|---|---|---|---:|---:|---:|
| Stakes | 0x595e5c0..0x595e80a | 0x64e64b0 | 544/586 | 542/542 | 586/586 |
| Jailed validators | 0x595c3a0..0x595c5f3 | 0x64e8738 | 553/595 | 551/551 | 595/595 |

Both use the stake base at +0x20, execution round at +0x60 and wrapping
warning count at +0x68. At the inclusive threshold the diagnostic
uses validator_set.rs:164:13 and returns to the lookup. The stake path
reloads +0x20 after logging. The jailed path reads +0x48 and passes
the second history at +0x28. Its reverse ring step subtracts 32 bytes
instead of the stake provider's 64. Both return the value at record+8
with tag 0x2e, or the committed round with tag 0x28 on a miss.

The [stake-provider corpus](../RE-008-node115-nested-certificate-decision/cases-provider.tsv)
checks 522 pre-existing tree and ring examples including wrapping counters
and saturation. A separate jailed case separates the two bases, checks
counter order, and exercises the empty variant. The existing proposer
slice lookup now shares the same cutoff calculation.

## Reconstruction and limits

The [probe](probe.rs) models only the accessed offsets and the observed
result niche. The two unused error variants stand in for the wider
error domain. Cell models the addressable committed round that is
reloaded across logging. Its value stays fixed. The diagnostic wrappers
keep separate formatting entries for committed and execution rounds.
The probe supplies the history restriction and logger as opaque boundaries.
The shared algorithm reads the selected history after the warning.
Using a single saturating add folded the separate overflow path. The
overflowing add with saturation on overflow reproduces the repeated
arithmetic. Testing empty before ring changed the dispatch order and
left the stake body one byte short.

The [verifier](verify.py) reproduces the Location by whitespace,
validates both slots, compares the label, two format descriptors and
Location including its file relocation, and checks each Rust symbol
role. Only the eleven real 4-byte PC32, PLT32 or GOTPCREL fields per
object are masked. Applying S + A - P at the recorded #115 destinations
predicts both complete FDEs. Flipping one bit in each unmasked byte
fails qualified comparison. Redirecting each field individually passes
the mask and fails the full prediction. These are two relocation-qualified
windows. Helper implementations, logger behavior, allocator state,
other error variants and whole-ELF equivalence remain open. No gate changed.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-9
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```
